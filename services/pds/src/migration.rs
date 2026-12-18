// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

pub(crate) mod legacy_event_log;

use std::fmt;
use std::path::Path;

use neco_atproto_core::Did;

pub(crate) use legacy_event_log::{LegacyEventRecord, MigrationStage};

use crate::persistent_state::{
    AccountTransitionJournal, PersistenceFailure, RepoTransactionJournal, JOURNAL_KEY_ACCOUNT,
    JOURNAL_KEY_REPO,
};
#[cfg(test)]
use crate::storage_ports::PdsMetadataWrite;
use crate::storage_ports::{
    BlobRead, MigrationReport, StorageError, StorageState, KEY_STORAGE_STATE, TABLE_JOURNALS,
    TABLE_META,
};
use crate::store_adapter::PdsStoreAdapter;
use crate::write_transaction::{
    decide_legacy_journal_completion, decide_migration_chunk, decide_migration_completion,
    Operation, TransactionFailure, TransactionTarget, TransactionView,
};

pub(crate) const MIGRATION_CHUNK_LEN: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopAt {
    None,
    BeforeCommit(usize),
    AfterCommit(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MigrationOutcome {
    AlreadyCurrent { migrated: Option<MigrationReport> },
    Completed { report: MigrationReport },
    Stopped { state: StorageState },
}

#[derive(Debug)]
pub(crate) enum MigrationFailure {
    CorruptRecord {
        stage: MigrationStage,
        offset: u64,
        seq: u64,
        source: StorageError,
    },
    TrailingBytes {
        stage: MigrationStage,
        offset: u64,
        remaining_bytes: u64,
    },
    UnsupportedVersion {
        stage: MigrationStage,
        found: u32,
    },
    InconsistentJournal {
        stage: MigrationStage,
        source: PersistenceFailure,
    },
    Read {
        stage: MigrationStage,
        source: PersistenceFailure,
    },
    Commit {
        stage: MigrationStage,
        source: PersistenceFailure,
    },
}

impl fmt::Display for MigrationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CorruptRecord {
                stage,
                offset,
                seq,
                source,
            } => write!(
                f,
                "legacy event log record is corrupt at {stage} (offset={offset}, seq={seq}): {source}"
            ),
            Self::TrailingBytes {
                stage,
                offset,
                remaining_bytes,
            } => write!(
                f,
                "legacy event log has {remaining_bytes} unreadable trailing bytes at {stage} (offset={offset})"
            ),
            Self::UnsupportedVersion { stage, found } => write!(
                f,
                "unsupported storage schema version {found} at {stage}"
            ),
            Self::InconsistentJournal { stage, source } => write!(
                f,
                "legacy journal is inconsistent at {stage}: {source}"
            ),
            Self::Read { stage, source } => {
                write!(f, "migration read failed at {stage}: {source}")
            }
            Self::Commit { stage, source } => {
                write!(f, "migration commit failed at {stage}: {source}")
            }
        }
    }
}

impl std::error::Error for MigrationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CorruptRecord { source, .. } => Some(source),
            Self::InconsistentJournal { source, .. }
            | Self::Read { source, .. }
            | Self::Commit { source, .. } => Some(source),
            Self::TrailingBytes { .. } | Self::UnsupportedVersion { .. } => None,
        }
    }
}

pub(crate) fn into_persistence_failure(err: MigrationFailure) -> PersistenceFailure {
    match err {
        MigrationFailure::UnsupportedVersion { found, .. } => {
            PersistenceFailure::UnsupportedSchemaVersion(found)
        }
        MigrationFailure::CorruptRecord { seq, .. } => {
            PersistenceFailure::decode_with_source("migrate legacy event log", seq.to_string(), err)
        }
        MigrationFailure::TrailingBytes { offset, .. } => PersistenceFailure::decode_with_source(
            "migrate legacy event log",
            offset.to_string(),
            err,
        ),
        MigrationFailure::InconsistentJournal { .. } => {
            PersistenceFailure::inconsistent_journal_with_source(
                "legacy journal completion failed",
                err,
            )
        }
        MigrationFailure::Read { .. } | MigrationFailure::Commit { .. } => {
            if let MigrationFailure::Read {
                source: PersistenceFailure::UnsupportedSchemaVersion(found),
                ..
            } = err
            {
                return PersistenceFailure::UnsupportedSchemaVersion(found);
            }
            PersistenceFailure::Database {
                operation: "migrate persistent store",
                subject: "migration".to_owned(),
                detail: err.to_string(),
                source: Some(Box::new(err)),
            }
        }
    }
}

#[cfg(test)]
fn read_storage_state_meta(meta: &dyn PdsMetadataWrite) -> Result<StorageState, MigrationFailure> {
    let raw = meta
        .get_kv(TABLE_META, KEY_STORAGE_STATE)
        .map_err(|err| MigrationFailure::Read {
            stage: MigrationStage::ReadLegacyLog,
            source: PersistenceFailure::from_storage(err),
        })?;
    if let Some(bytes) = raw {
        return serde_json::from_slice(&bytes).map_err(|err| MigrationFailure::Read {
            stage: MigrationStage::ReadLegacyLog,
            source: PersistenceFailure::decode_with_source(
                "decode storage state",
                KEY_STORAGE_STATE,
                err,
            ),
        });
    }
    let version = meta
        .schema_version()
        .map_err(|err| MigrationFailure::Read {
            stage: MigrationStage::ReadLegacyLog,
            source: PersistenceFailure::from_storage(err),
        })?;
    match version {
        7 => Ok(StorageState::Legacy7 {
            after_seq: None,
            report: MigrationReport { imported: 0 },
        }),
        8 => Ok(StorageState::Current8 { migrated: None }),
        other => Err(MigrationFailure::UnsupportedVersion {
            stage: MigrationStage::ReadLegacyLog,
            found: other,
        }),
    }
}

fn read_storage_state_view(view: &TransactionView<'_>) -> Result<StorageState, PersistenceFailure> {
    if let Some(bytes) = view.get_kv(TABLE_META, KEY_STORAGE_STATE)? {
        return serde_json::from_slice(&bytes).map_err(|err| {
            PersistenceFailure::decode_with_source("decode storage state", KEY_STORAGE_STATE, err)
        });
    }
    match view.schema_version()? {
        7 => Ok(StorageState::Legacy7 {
            after_seq: None,
            report: MigrationReport { imported: 0 },
        }),
        8 => Ok(StorageState::Current8 { migrated: None }),
        found => Err(PersistenceFailure::UnsupportedSchemaVersion(found)),
    }
}

fn map_tx_failure(stage: MigrationStage, err: TransactionFailure) -> MigrationFailure {
    match err {
        TransactionFailure::Read { source, .. } => {
            if let PersistenceFailure::UnsupportedSchemaVersion(found) = source {
                return MigrationFailure::UnsupportedVersion { stage, found };
            }
            if stage == MigrationStage::CompleteLegacyJournals
                && matches!(
                    source,
                    PersistenceFailure::InconsistentJournal { .. }
                        | PersistenceFailure::InconsistentHead { .. }
                        | PersistenceFailure::DecodeFailure { .. }
                        | PersistenceFailure::CidMismatch { .. }
                )
            {
                MigrationFailure::InconsistentJournal { stage, source }
            } else {
                MigrationFailure::Read { stage, source }
            }
        }
        TransactionFailure::Commit { source, .. }
        | TransactionFailure::CommitEvents { source, .. } => {
            MigrationFailure::Commit { stage, source }
        }
    }
}

fn run_with_committer(
    state: StorageState,
    legacy_dir: &Path,
    chunk_len: usize,
    stop_at: StopAt,
    mut commit_chunk: impl FnMut(&[LegacyEventRecord], &StorageState) -> Result<(), MigrationFailure>,
    mut commit_completion: impl FnMut(&StorageState) -> Result<(), MigrationFailure>,
) -> Result<MigrationOutcome, MigrationFailure> {
    if chunk_len == 0 {
        return Err(MigrationFailure::Read {
            stage: MigrationStage::ImportChunk,
            source: PersistenceFailure::io(
                "migrate legacy events",
                "chunk_len",
                "chunk_len must be at least 1",
            ),
        });
    }
    let (mut after_seq, mut report) = match state {
        StorageState::Current8 { migrated } => {
            return Ok(MigrationOutcome::AlreadyCurrent { migrated });
        }
        StorageState::Legacy7 { after_seq, report } => (after_seq, report),
    };

    let all_records = legacy_event_log::read_all_records(legacy_dir)?;
    let records: Vec<LegacyEventRecord> = match after_seq {
        Some(prev) => all_records.into_iter().filter(|r| r.seq > prev).collect(),
        None => all_records,
    };

    for (idx, chunk) in records.chunks(chunk_len).enumerate() {
        let chunk_number = idx + 1;
        if stop_at == StopAt::BeforeCommit(chunk_number) {
            return Ok(MigrationOutcome::Stopped {
                state: StorageState::Legacy7 { after_seq, report },
            });
        }
        let next_after_seq = chunk.last().map(|r| r.seq).or(after_seq);
        let next_report = MigrationReport {
            imported: report.imported.saturating_add(chunk.len() as u64),
        };
        let next_state = StorageState::Legacy7 {
            after_seq: next_after_seq,
            report: next_report,
        };
        commit_chunk(chunk, &next_state)?;
        after_seq = next_after_seq;
        report = next_report;
        if stop_at == StopAt::AfterCommit(chunk_number) {
            return Ok(MigrationOutcome::Stopped { state: next_state });
        }
    }

    let final_state = StorageState::Current8 {
        migrated: Some(report),
    };
    commit_completion(&final_state)?;
    Ok(MigrationOutcome::Completed { report })
}

#[cfg(test)]
pub(crate) fn run(
    meta: &dyn PdsMetadataWrite,
    legacy_dir: &Path,
    chunk_len: usize,
    stop_at: StopAt,
) -> Result<MigrationOutcome, MigrationFailure> {
    let state = read_storage_state_meta(meta)?;
    run_with_committer(
        state,
        legacy_dir,
        chunk_len,
        stop_at,
        |chunk, next_state| {
            let ops =
                crate::write_transaction::migration::build_migration_chunk_ops(chunk, next_state)
                    .map_err(|source| MigrationFailure::Commit {
                    stage: MigrationStage::ImportChunk,
                    source,
                })?;
            meta.apply_batch(&ops)
                .map_err(|err| MigrationFailure::Commit {
                    stage: MigrationStage::ImportChunk,
                    source: PersistenceFailure::from_storage(err),
                })
        },
        |final_state| {
            let ops =
                crate::write_transaction::migration::build_migration_completion_ops(final_state)
                    .map_err(|source| MigrationFailure::Commit {
                        stage: MigrationStage::CompleteMigration,
                        source,
                    })?;
            meta.apply_batch(&ops)
                .map_err(|err| MigrationFailure::Commit {
                    stage: MigrationStage::CompleteMigration,
                    source: PersistenceFailure::from_storage(err),
                })
        },
    )
}

pub(crate) fn migrate_adapter(
    adapter: &PdsStoreAdapter,
    legacy_dir: &Path,
    chunk_len: usize,
    stop_at: StopAt,
) -> Result<MigrationOutcome, MigrationFailure> {
    let state = adapter
        .read(read_storage_state_view)
        .map_err(|source| MigrationFailure::Read {
            stage: MigrationStage::ReadLegacyLog,
            source,
        })?
        .map_err(|source| match source {
            PersistenceFailure::UnsupportedSchemaVersion(found) => {
                MigrationFailure::UnsupportedVersion {
                    stage: MigrationStage::ReadLegacyLog,
                    found,
                }
            }
            other => MigrationFailure::Read {
                stage: MigrationStage::ReadLegacyLog,
                source: other,
            },
        })?;
    run_with_committer(
        state,
        legacy_dir,
        chunk_len,
        stop_at,
        |chunk, next_state| {
            let _ = adapter
                .transact(
                    Operation::EventImport,
                    TransactionTarget::StoreMeta,
                    |view| decide_migration_chunk(view, chunk, next_state),
                )
                .map_err(|err| map_tx_failure(MigrationStage::ImportChunk, err))?;
            Ok(())
        },
        |final_state| {
            let _ = adapter
                .transact(
                    Operation::EventImport,
                    TransactionTarget::StoreMeta,
                    |view| decide_migration_completion(view, final_state),
                )
                .map_err(|err| map_tx_failure(MigrationStage::CompleteMigration, err))?;
            Ok(())
        },
    )
}

fn inspect_journal_target(
    view: &TransactionView<'_>,
) -> Result<Option<TransactionTarget>, PersistenceFailure> {
    let repo_bytes = view.get_kv(TABLE_JOURNALS, JOURNAL_KEY_REPO)?;
    let account_bytes = view.get_kv(TABLE_JOURNALS, JOURNAL_KEY_ACCOUNT)?;
    if repo_bytes.is_none() && account_bytes.is_none() {
        return Ok(None);
    }
    let repo_did = repo_bytes
        .as_deref()
        .and_then(|bytes| serde_json::from_slice::<RepoTransactionJournal>(bytes).ok())
        .and_then(|journal| Did::new(&journal.did).ok());
    let account_did = account_bytes
        .as_deref()
        .and_then(|bytes| serde_json::from_slice::<AccountTransitionJournal>(bytes).ok())
        .and_then(|journal| Did::new(journal.did()).ok());
    Ok(Some(TransactionTarget::LegacyJournal {
        repo_did,
        account_did,
    }))
}

pub(crate) fn complete_legacy_journals(
    adapter: &PdsStoreAdapter,
    blobs: &dyn BlobRead,
) -> Result<(), MigrationFailure> {
    let target = adapter
        .read(inspect_journal_target)
        .map_err(|source| MigrationFailure::Read {
            stage: MigrationStage::CompleteLegacyJournals,
            source,
        })?
        .map_err(|source| MigrationFailure::Read {
            stage: MigrationStage::CompleteLegacyJournals,
            source,
        })?;
    let Some(target) = target else {
        return Ok(());
    };
    let _ = adapter
        .transact(Operation::LegacyJournalCompletion, target, |view| {
            decide_legacy_journal_completion(view, blobs)
        })
        .map_err(|err| map_tx_failure(MigrationStage::CompleteLegacyJournals, err))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::error::Error;
    use std::fs;
    use std::path::PathBuf;

    use crate::redb_store::RedbMetadataStore;
    use crate::retention::{RepositoryRetention, RetentionOwner};
    use crate::storage_ports::{
        MetadataBatchOp, PdsMetadataRead, StorageErrorKind, KEY_SCHEMA_VERSION, TABLE_ACCOUNTS,
        TABLE_ACCOUNT_TRANSITION_RECEIPTS, TABLE_DID_DOC_RECEIPTS, TABLE_EVENT_IDENTITY_INDEX,
        TABLE_NOTIFICATIONS, TABLE_OAUTH_AUTH_CODES, TABLE_OAUTH_PAR_REQUESTS, TABLE_OAUTH_TOKENS,
        TABLE_REPO_HEADS, TABLE_REPO_RETENTION,
    };

    #[derive(Clone)]
    struct RawLegacyRecord {
        seq: u64,
        id_bytes: Vec<u8>,
        payload: Vec<u8>,
    }

    fn legacy_fixture_dir(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("legacy")
            .join(name)
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).expect("mkdir dst");
        for entry in fs::read_dir(src).expect("readdir src") {
            let entry = entry.expect("entry");
            let dst_path = dst.join(entry.file_name());
            if entry.file_type().expect("type").is_dir() {
                copy_dir_recursive(&entry.path(), &dst_path);
            } else {
                fs::copy(entry.path(), &dst_path).expect("copy file");
            }
        }
    }

    fn parse_raw_legacy_log(path: &Path) -> Vec<RawLegacyRecord> {
        let bytes = fs::read(path).expect("read raw events.log");
        let mut offset = 0usize;
        let mut records = Vec::new();
        while offset < bytes.len() {
            let header = &bytes[offset..offset + 16];
            let seq = u64::from_le_bytes(header[0..8].try_into().expect("seq"));
            let id_len = u32::from_le_bytes(header[8..12].try_into().expect("id_len")) as usize;
            let payload_len =
                u32::from_le_bytes(header[12..16].try_into().expect("payload_len")) as usize;
            let id_start = offset + 16;
            let payload_start = id_start + id_len;
            let next = payload_start + payload_len;
            records.push(RawLegacyRecord {
                seq,
                id_bytes: bytes[id_start..payload_start].to_vec(),
                payload: bytes[payload_start..next].to_vec(),
            });
            offset = next;
        }
        records
    }

    fn encode_raw_legacy_log(records: &[RawLegacyRecord]) -> Vec<u8> {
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

    struct ExpectedMigrationSet {
        events: Vec<(u64, String, String)>,
        identity_index: BTreeMap<String, u64>,
    }

    fn expected_from_raw(records: &[RawLegacyRecord]) -> ExpectedMigrationSet {
        let mut by_seq = BTreeMap::new();
        for rec in records {
            by_seq.insert(rec.seq, rec.clone());
        }
        let mut events = Vec::new();
        let mut identity_index = BTreeMap::new();
        for (seq, rec) in by_seq {
            let identity = String::from_utf8(rec.id_bytes).expect("utf8 identity");
            let json: serde_json::Value =
                serde_json::from_slice(&rec.payload).expect("payload json");
            let sequenced_at = json["sequenced_at"]
                .as_str()
                .expect("sequenced_at")
                .to_owned();
            identity_index.insert(identity.clone(), seq);
            events.push((seq, identity, sequenced_at));
        }
        ExpectedMigrationSet {
            events,
            identity_index,
        }
    }

    fn create_v7_redb_store(dir: &Path) -> RedbMetadataStore {
        let init = RedbMetadataStore::open(dir).expect("init redb");
        init.apply_batch(&[
            MetadataBatchOp::Delete {
                table: TABLE_META,
                key: KEY_STORAGE_STATE.to_owned(),
            },
            MetadataBatchOp::Put {
                table: TABLE_META,
                key: KEY_SCHEMA_VERSION.to_owned(),
                value: 7u32.to_le_bytes().to_vec(),
            },
        ])
        .expect("seed v7 schema");
        drop(init);
        RedbMetadataStore::open_for_migration(dir).expect("open v7 for migration")
    }

    fn build_duplicate_test_events_dir() -> (tempfile::TempDir, ExpectedMigrationSet) {
        let raw_records = parse_raw_legacy_log(&legacy_fixture_dir("events_v7").join("events.log"));
        assert!(raw_records.len() >= 4, "expected multiple v7 records");
        let max_seq = raw_records.iter().map(|r| r.seq).max().expect("max seq");

        let mut records = raw_records.clone();
        let dup_identity_src = raw_records[0].clone();
        records.push(RawLegacyRecord {
            seq: max_seq + 10,
            id_bytes: dup_identity_src.id_bytes,
            payload: dup_identity_src.payload,
        });

        let dup_seq_src = raw_records[1].clone();
        let mut modified_json: serde_json::Value =
            serde_json::from_slice(&dup_seq_src.payload).expect("json");
        modified_json["sequenced_at"] = serde_json::json!("2026-12-02T00:00:00Z");
        records.push(RawLegacyRecord {
            seq: dup_seq_src.seq,
            id_bytes: dup_seq_src.id_bytes,
            payload: serde_json::to_vec(&modified_json).expect("encode modified"),
        });

        let expected = expected_from_raw(&records);
        let dir = tempfile::tempdir().expect("legacy events dir");
        fs::write(
            dir.path().join("events.log"),
            encode_raw_legacy_log(&records),
        )
        .expect("write events.log");
        (dir, expected)
    }

    #[test]
    fn migration_resume_across_all_chunk_lengths_and_after_commit_stops() {
        let (legacy_dir, expected) = build_duplicate_test_events_dir();
        let expected_events = &expected.events;
        let expected_index = &expected.identity_index;
        let total = expected_events.len();

        for chunk_len in 1..=(total + 1) {
            let num_chunks = total.div_ceil(chunk_len);
            for stop_chunk in 1..=num_chunks {
                let db_dir = tempfile::tempdir().expect("db dir");
                let meta = create_v7_redb_store(db_dir.path());

                let stopped = run(
                    &meta,
                    legacy_dir.path(),
                    chunk_len,
                    StopAt::AfterCommit(stop_chunk),
                )
                .expect("stop after commit");
                assert!(matches!(
                    stopped,
                    MigrationOutcome::Stopped {
                        state: StorageState::Legacy7 { .. }
                    }
                ));
                assert_eq!(meta.schema_version().expect("version"), 7);

                let completed = run(&meta, legacy_dir.path(), chunk_len, StopAt::None)
                    .expect("resume migration");
                assert_eq!(
                    completed,
                    MigrationOutcome::Completed {
                        report: MigrationReport {
                            imported: total as u64,
                        },
                    }
                );
                assert_eq!(meta.schema_version().expect("version"), 8);
                assert!(meta
                    .get_kv(TABLE_META, KEY_SCHEMA_VERSION)
                    .expect("old version key")
                    .is_none());

                let migrated_events = meta.all_events().expect("all events");
                assert_eq!(
                    migrated_events.len(),
                    expected_events.len(),
                    "event count mismatch for chunk_len={chunk_len}, stop_chunk={stop_chunk}"
                );
                let actual_events: Vec<(u64, String, String)> = expected_events
                    .iter()
                    .map(|(seq, _, _)| {
                        let ev = meta
                            .get_event_by_seq(*seq)
                            .expect("get event by seq")
                            .expect("expected seq present");
                        let id = ev.identity().expect("ev id");
                        (*seq, id, ev.sequenced_at().to_owned())
                    })
                    .collect();
                assert_eq!(
                    &actual_events, expected_events,
                    "mismatch for chunk_len={chunk_len}, stop_chunk={stop_chunk}"
                );

                for (identity, expected_seq) in expected_index {
                    assert_eq!(
                        meta.lookup_event_seq_by_identity(identity)
                            .expect("lookup index"),
                        Some(*expected_seq),
                        "identity index mismatch for {identity} at chunk_len={chunk_len}"
                    );
                }

                drop(meta);
                assert!(RedbMetadataStore::open(db_dir.path()).is_ok());
            }
        }
    }

    #[test]
    fn migration_all_or_nothing_before_commit_stops() {
        let (legacy_dir, expected) = build_duplicate_test_events_dir();
        let expected_events = &expected.events;
        let total = expected_events.len();

        for chunk_len in 1..=(total + 1) {
            let num_chunks = total.div_ceil(chunk_len);
            for stop_chunk in 1..=num_chunks {
                let db_dir = tempfile::tempdir().expect("db dir");
                let meta = create_v7_redb_store(db_dir.path());

                let stopped = run(
                    &meta,
                    legacy_dir.path(),
                    chunk_len,
                    StopAt::BeforeCommit(stop_chunk),
                )
                .expect("stop before commit");

                let committed_count = (stop_chunk - 1) * chunk_len;
                let prefix = &expected_events[..committed_count];
                let expected_after_seq = prefix.last().map(|(seq, _, _)| *seq);
                assert_eq!(
                    stopped,
                    MigrationOutcome::Stopped {
                        state: StorageState::Legacy7 {
                            after_seq: expected_after_seq,
                            report: MigrationReport {
                                imported: committed_count as u64,
                            },
                        },
                    }
                );
                assert_eq!(meta.all_events().expect("events").len(), committed_count);
                let distinct_ids: BTreeSet<&str> =
                    prefix.iter().map(|(_, id, _)| id.as_str()).collect();
                assert_eq!(
                    meta.list_kv(TABLE_EVENT_IDENTITY_INDEX)
                        .expect("index")
                        .len(),
                    distinct_ids.len()
                );
                assert_eq!(meta.schema_version().expect("version"), 7);

                drop(meta);
                let err = RedbMetadataStore::open(db_dir.path()).unwrap_err();
                assert_eq!(err.kind, StorageErrorKind::UnsupportedSchemaVersion(7));
            }
        }
    }

    #[test]
    fn migration_all_or_nothing_rejects_corrupt_record_and_trailing_bytes() {
        let src_log = legacy_fixture_dir("events_v7").join("events.log");
        let original_bytes = fs::read(&src_log).expect("read original log");
        let raw_records = parse_raw_legacy_log(&src_log);
        assert!(raw_records.len() >= 3);

        {
            let legacy_dir = tempfile::tempdir().expect("legacy dir");
            let mut mutated = original_bytes.clone();
            mutated.extend_from_slice(b"short-tail");
            fs::write(legacy_dir.path().join("events.log"), mutated).expect("write");

            let db_dir = tempfile::tempdir().expect("db dir");
            let meta = create_v7_redb_store(db_dir.path());
            let err = run(&meta, legacy_dir.path(), MIGRATION_CHUNK_LEN, StopAt::None)
                .expect_err("trailing bytes must fail");
            assert!(matches!(
                err,
                MigrationFailure::TrailingBytes {
                    stage: MigrationStage::ReadLegacyLog,
                    offset,
                    remaining_bytes: 10,
                } if offset == original_bytes.len() as u64
            ));
            assert_eq!(meta.schema_version().expect("version"), 7);
            assert!(meta.all_events().expect("events").is_empty());
        }

        {
            let legacy_dir = tempfile::tempdir().expect("legacy dir");
            let last_record_len = 16
                + raw_records.last().expect("last").id_bytes.len()
                + raw_records.last().expect("last").payload.len();
            let last_offset = (original_bytes.len() - last_record_len) as u64;
            let cut_len = original_bytes.len() - 10;
            fs::write(
                legacy_dir.path().join("events.log"),
                &original_bytes[..cut_len],
            )
            .expect("write");

            let db_dir = tempfile::tempdir().expect("db dir");
            let meta = create_v7_redb_store(db_dir.path());
            let err = run(&meta, legacy_dir.path(), MIGRATION_CHUNK_LEN, StopAt::None)
                .expect_err("truncated record must fail");
            assert!(matches!(
                err,
                MigrationFailure::TrailingBytes {
                    stage: MigrationStage::ReadLegacyLog,
                    offset,
                    remaining_bytes,
                } if offset == last_offset && remaining_bytes == (last_record_len - 10) as u64
            ));
            assert_eq!(meta.schema_version().expect("version"), 7);
            assert!(meta.all_events().expect("events").is_empty());
        }

        {
            let legacy_dir = tempfile::tempdir().expect("legacy dir");
            let mut mutated = raw_records.clone();
            let corrupt_offset = (16 + mutated[0].id_bytes.len() + mutated[0].payload.len()) as u64;
            let corrupt_seq = mutated[1].seq;
            mutated[1].payload = b"{not-valid-legacy-json".to_vec();
            fs::write(
                legacy_dir.path().join("events.log"),
                encode_raw_legacy_log(&mutated),
            )
            .expect("write");

            let db_dir = tempfile::tempdir().expect("db dir");
            let meta = create_v7_redb_store(db_dir.path());
            let err = run(&meta, legacy_dir.path(), MIGRATION_CHUNK_LEN, StopAt::None)
                .expect_err("corrupt body must fail");
            assert!(matches!(
                err,
                MigrationFailure::CorruptRecord {
                    stage: MigrationStage::ReadLegacyLog,
                    offset,
                    seq,
                    ref source,
                } if offset == corrupt_offset && seq == corrupt_seq && source.kind == StorageErrorKind::Decode
            ));
            let storage_err = err.source().expect("StorageError source");
            assert!(storage_err
                .source()
                .and_then(|s| s.downcast_ref::<serde_json::Error>())
                .is_some());
            assert_eq!(meta.schema_version().expect("version"), 7);
            assert!(meta.all_events().expect("events").is_empty());
        }
    }

    #[test]
    fn migration_all_or_nothing_accepts_missing_ops_and_rejects_v6() {
        let raw_records = parse_raw_legacy_log(&legacy_fixture_dir("events_v7").join("events.log"));
        let mut without_ops = raw_records[0].clone();
        let mut val: serde_json::Value =
            serde_json::from_slice(&without_ops.payload).expect("json");
        val.as_object_mut().expect("obj").remove("ops");
        without_ops.payload = serde_json::to_vec(&val).expect("encode");

        let legacy_dir = tempfile::tempdir().expect("legacy dir");
        fs::write(
            legacy_dir.path().join("events.log"),
            encode_raw_legacy_log(&[without_ops.clone()]),
        )
        .expect("write");

        let db_dir = tempfile::tempdir().expect("db dir");
        let meta = create_v7_redb_store(db_dir.path());
        let outcome = run(&meta, legacy_dir.path(), MIGRATION_CHUNK_LEN, StopAt::None)
            .expect("migrate event without ops");
        assert_eq!(
            outcome,
            MigrationOutcome::Completed {
                report: MigrationReport { imported: 1 }
            }
        );
        let decoded = meta
            .get_event_by_seq(without_ops.seq)
            .expect("get")
            .expect("present");
        assert!(decoded.repository_ops().expect("ops").is_empty());

        let v6_dir = tempfile::tempdir().expect("v6 dir");
        let init = RedbMetadataStore::open(v6_dir.path()).expect("init");
        init.apply_batch(&[
            MetadataBatchOp::Delete {
                table: TABLE_META,
                key: KEY_STORAGE_STATE.to_owned(),
            },
            MetadataBatchOp::Put {
                table: TABLE_META,
                key: KEY_SCHEMA_VERSION.to_owned(),
                value: 6u32.to_le_bytes().to_vec(),
            },
        ])
        .expect("seed v6");
        drop(init);
        assert_eq!(
            RedbMetadataStore::open_for_migration(v6_dir.path())
                .unwrap_err()
                .kind,
            StorageErrorKind::UnsupportedSchemaVersion(6)
        );
    }

    #[test]
    fn migration_all_or_nothing_completes_legacy_journals_including_after_current8_stop() {
        for name in [
            "journal_repo_prepared",
            "journal_repo_published",
            "journal_repo_published_event_present",
            "journal_repo_event_appended",
        ] {
            let dir = tempfile::tempdir().expect("repo journal dir");
            copy_dir_recursive(&legacy_fixture_dir(name), dir.path());

            let adapter = PdsStoreAdapter::open(dir.path()).expect(name);
            drop(adapter);
            let reopened = PdsStoreAdapter::open(dir.path()).expect("idempotent reopen");
            reopened
                .read(|view| {
                    assert!(view
                        .get_kv(TABLE_JOURNALS, JOURNAL_KEY_REPO)
                        .expect("journal")
                        .is_none());
                    let head_bytes = view
                        .get_kv(TABLE_REPO_HEADS, "did:plc:alice")
                        .expect("head")
                        .expect("head present");
                    let head: crate::persistent_state::RepoHead =
                        serde_json::from_slice(&head_bytes).expect("decode head");
                    assert_eq!(head.did, "did:plc:alice");

                    let ret_bytes = view
                        .get_kv(TABLE_REPO_RETENTION, "did:plc:alice")
                        .expect("retention")
                        .expect("retention present");
                    let retention: RepositoryRetention =
                        serde_json::from_slice(&ret_bytes).expect("decode retention");
                    assert!(retention
                        .owners()
                        .any(|o| matches!(o, RetentionOwner::PublishedRepository(d) if d == "did:plc:alice")));
                    assert!(!retention
                        .owners()
                        .any(|o| matches!(o, RetentionOwner::PreparedRepositoryTransaction(_))));

                    let notif_bytes = view
                        .get_kv(TABLE_NOTIFICATIONS, "did:plc:bob")
                        .expect("notif")
                        .expect("notif present");
                    let notifs: Vec<crate::persistent_state::StoredNotification> =
                        serde_json::from_slice(&notif_bytes).expect("decode notifs");
                    assert_eq!(notifs.len(), 1);

                    let events = view.all_events().expect("events");
                    assert_eq!(events.len(), 2, "no duplicate events for {name}");
                    for ev in &events {
                        let id = ev.identity().expect("id");
                        assert_eq!(
                            view.lookup_event_seq_by_identity(&id).expect("idx"),
                            Some(ev.cursor())
                        );
                    }
                    assert_eq!(view.schema_version().expect("version"), 8);
                })
                .expect("read");
        }

        {
            let dir = tempfile::tempdir().expect("repo inconsistent dir");
            copy_dir_recursive(&legacy_fixture_dir("journal_repo_inconsistent"), dir.path());
            let err = match PdsStoreAdapter::open(dir.path()) {
                Ok(_) => panic!("inconsistent repo journal must fail"),
                Err(err) => err,
            };
            assert!(matches!(
                err,
                PersistenceFailure::InconsistentJournal { .. }
            ));
            assert!(err
                .source()
                .and_then(|s| s.downcast_ref::<MigrationFailure>())
                .is_some_and(|m| matches!(m, MigrationFailure::InconsistentJournal { .. })));

            let redb = RedbMetadataStore::open_for_migration(dir.path()).expect("inspect");
            assert!(redb
                .get_kv(TABLE_JOURNALS, JOURNAL_KEY_REPO)
                .expect("journal")
                .is_some());
        }

        for name in [
            "journal_account_prepared",
            "journal_account_published",
            "journal_account_published_event_present",
        ] {
            let dir = tempfile::tempdir().expect("account journal dir");
            copy_dir_recursive(&legacy_fixture_dir(name), dir.path());

            let adapter = PdsStoreAdapter::open(dir.path()).expect(name);
            adapter
                .read(|view| {
                    assert!(view
                        .get_kv(TABLE_JOURNALS, JOURNAL_KEY_ACCOUNT)
                        .expect("journal")
                        .is_none());
                    assert!(view
                        .get_kv(TABLE_ACCOUNTS, "did:plc:alice")
                        .expect("account")
                        .is_some());
                    assert_eq!(
                        view.resolve_handle("alice.test")
                            .expect("handle")
                            .as_deref(),
                        Some("did:plc:alice")
                    );
                    assert!(view
                        .get_kv(TABLE_DID_DOC_RECEIPTS, "did:plc:alice")
                        .expect("doc receipt")
                        .is_some());
                    assert!(!view
                        .list_kv(TABLE_ACCOUNT_TRANSITION_RECEIPTS)
                        .expect("transition receipts")
                        .is_empty());
                    assert!(view
                        .get_kv(TABLE_OAUTH_TOKENS, "tok-revoked-1")
                        .expect("oauth tok")
                        .is_none());
                    assert!(view
                        .get_kv(TABLE_OAUTH_AUTH_CODES, "code-revoked-1")
                        .expect("oauth code")
                        .is_none());
                    assert!(view
                        .get_kv(TABLE_OAUTH_PAR_REQUESTS, "par-revoked-1")
                        .expect("oauth par")
                        .is_none());
                    assert!(view
                        .get_kv(TABLE_OAUTH_PAR_REQUESTS, "par-keep-other")
                        .expect("unrelated par")
                        .is_some());
                    let events = view.all_events().expect("events");
                    assert!(!events.is_empty());
                    let mut seqs = BTreeSet::new();
                    for ev in &events {
                        assert!(seqs.insert(ev.cursor()), "no duplicate seq for {name}");
                    }
                    assert_eq!(view.schema_version().expect("version"), 8);
                })
                .expect("read");
        }

        {
            let dir = tempfile::tempdir().expect("account inconsistent dir");
            copy_dir_recursive(
                &legacy_fixture_dir("journal_account_inconsistent"),
                dir.path(),
            );
            let err = match PdsStoreAdapter::open(dir.path()) {
                Ok(_) => panic!("inconsistent account journal must fail"),
                Err(err) => err,
            };
            assert!(matches!(
                err,
                PersistenceFailure::InconsistentJournal { .. }
            ));

            let redb = RedbMetadataStore::open_for_migration(dir.path()).expect("inspect");
            assert!(redb
                .get_kv(TABLE_JOURNALS, JOURNAL_KEY_ACCOUNT)
                .expect("journal")
                .is_some());
        }

        {
            let dir = tempfile::tempdir().expect("current8 before journal dir");
            copy_dir_recursive(&legacy_fixture_dir("journal_repo_prepared"), dir.path());
            {
                let redb = RedbMetadataStore::open_for_migration(dir.path()).expect("open v7");
                let outcome = run(
                    &redb,
                    &dir.path().join("events"),
                    MIGRATION_CHUNK_LEN,
                    StopAt::None,
                )
                .expect("migrate to Current8");
                assert!(matches!(outcome, MigrationOutcome::Completed { .. }));
                assert_eq!(redb.schema_version().expect("version"), 8);
                assert!(redb
                    .get_kv(TABLE_JOURNALS, JOURNAL_KEY_REPO)
                    .expect("journal still pending")
                    .is_some());
            }
            let adapter = PdsStoreAdapter::open(dir.path()).expect("reopen after Current8");
            adapter
                .read(|view| {
                    assert!(view
                        .get_kv(TABLE_JOURNALS, JOURNAL_KEY_REPO)
                        .expect("journal completed")
                        .is_none());
                    assert_eq!(view.all_events().expect("events").len(), 2);
                })
                .expect("read");
        }
    }
}
