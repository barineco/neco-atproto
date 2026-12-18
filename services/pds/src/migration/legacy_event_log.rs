// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use neco_atproto_sync::{
    DurableEventProof, PdsEventAuthScope, PdsEventCoverage, PdsEventCursor, PdsEventFailure,
    PdsEventIdentity, PdsEventWitness, PdsSourceGeneration,
};
use serde::{Deserialize, Serialize};

use crate::event_codec::encode_event;
use crate::migration::MigrationFailure;
use crate::persistent_state::{
    DurableEvent, DurableRepoOp, LegacyDurableEventFields, PersistenceFailure,
};
use crate::storage_ports::{StorageError, StorageErrorKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MigrationStage {
    ReadLegacyLog,
    ImportChunk,
    CompleteMigration,
    CompleteLegacyJournals,
}

impl fmt::Display for MigrationStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ReadLegacyLog => "ReadLegacyLog",
            Self::ImportChunk => "ImportChunk",
            Self::CompleteMigration => "CompleteMigration",
            Self::CompleteLegacyJournals => "CompleteLegacyJournals",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LegacyDurableEvent {
    binding_identity: String,
    identity: PdsEventIdentity,
    generation: PdsSourceGeneration,
    cursor: PdsEventCursor,
    sequenced_at: String,
    kind: String,
    subject_revision: String,
    payload: Vec<u8>,
    #[serde(default)]
    ops: Vec<DurableRepoOp>,
    proof: DurableEventProof,
    event_witness: PdsEventWitness,
    coverage: PdsEventCoverage,
    auth_scope: PdsEventAuthScope,
    capability_identity: String,
}

impl LegacyDurableEvent {
    fn event_identity(&self) -> Result<String, PdsEventFailure> {
        self.identity.identity()
    }

    pub(crate) fn into_durable_event(self) -> DurableEvent {
        DurableEvent::from_legacy_fields(LegacyDurableEventFields {
            binding_identity: self.binding_identity,
            identity: self.identity,
            generation: self.generation,
            cursor: self.cursor,
            sequenced_at: self.sequenced_at,
            kind: self.kind,
            subject_revision: self.subject_revision,
            payload: self.payload,
            ops: self.ops,
            proof: self.proof,
            event_witness: self.event_witness,
            coverage: self.coverage,
            auth_scope: self.auth_scope,
            capability_identity: self.capability_identity,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LegacyEventRecord {
    pub(crate) seq: u64,
    pub(crate) identity: String,
    pub(crate) encoded_bytes: Vec<u8>,
}

fn read_io_failure(op: &'static str, subject: String, err: std::io::Error) -> MigrationFailure {
    MigrationFailure::Read {
        stage: MigrationStage::ReadLegacyLog,
        source: PersistenceFailure::io_with_source(op, subject, err),
    }
}

pub(crate) fn read_records(
    dir: &Path,
    from_offset: u64,
    limit: usize,
) -> Result<(Vec<LegacyEventRecord>, u64), MigrationFailure> {
    let log_path = dir.join("events.log");
    if !log_path.exists() {
        return Ok((Vec::new(), from_offset));
    }
    let mut file = File::open(&log_path).map_err(|err| {
        read_io_failure("open legacy event log", log_path.display().to_string(), err)
    })?;
    let total_len = file
        .metadata()
        .map_err(|err| {
            read_io_failure("stat legacy event log", log_path.display().to_string(), err)
        })?
        .len();
    if from_offset > total_len {
        return Err(MigrationFailure::Read {
            stage: MigrationStage::ReadLegacyLog,
            source: PersistenceFailure::io(
                "seek legacy event log",
                log_path.display().to_string(),
                format!("offset {from_offset} exceeds file length {total_len}"),
            ),
        });
    }
    let mut offset = from_offset;
    file.seek(SeekFrom::Start(offset))
        .map_err(|err| read_io_failure("seek legacy event log", offset.to_string(), err))?;

    let mut records = Vec::new();
    while records.len() < limit && offset < total_len {
        let remaining = total_len - offset;
        if remaining < 16 {
            return Err(MigrationFailure::TrailingBytes {
                stage: MigrationStage::ReadLegacyLog,
                offset,
                remaining_bytes: remaining,
            });
        }
        let mut header = [0u8; 16];
        file.read_exact(&mut header)
            .map_err(|err| read_io_failure("read legacy event header", offset.to_string(), err))?;
        let [s0, s1, s2, s3, s4, s5, s6, s7, i0, i1, i2, i3, p0, p1, p2, p3] = header;
        let seq = u64::from_le_bytes([s0, s1, s2, s3, s4, s5, s6, s7]);
        let id_len = u32::from_le_bytes([i0, i1, i2, i3]);
        let payload_len = u32::from_le_bytes([p0, p1, p2, p3]);
        let Some(record_total) = 16u64
            .checked_add(u64::from(id_len))
            .and_then(|v| v.checked_add(u64::from(payload_len)))
        else {
            return Err(MigrationFailure::TrailingBytes {
                stage: MigrationStage::ReadLegacyLog,
                offset,
                remaining_bytes: remaining,
            });
        };
        if offset
            .checked_add(record_total)
            .is_none_or(|end| end > total_len)
        {
            return Err(MigrationFailure::TrailingBytes {
                stage: MigrationStage::ReadLegacyLog,
                offset,
                remaining_bytes: remaining,
            });
        }

        let payload_offset = offset + 16 + u64::from(id_len);
        file.seek(SeekFrom::Start(payload_offset))
            .map_err(|err| read_io_failure("seek legacy event payload", seq.to_string(), err))?;
        let payload_size = usize::try_from(payload_len).map_err(|err| MigrationFailure::Read {
            stage: MigrationStage::ReadLegacyLog,
            source: PersistenceFailure::decode_with_source(
                "read legacy event payload",
                seq.to_string(),
                err,
            ),
        })?;
        let mut payload_buf = vec![0u8; payload_size];
        file.read_exact(&mut payload_buf)
            .map_err(|err| read_io_failure("read legacy event payload", seq.to_string(), err))?;

        let legacy: LegacyDurableEvent = serde_json::from_slice(&payload_buf).map_err(|err| {
            MigrationFailure::CorruptRecord {
                stage: MigrationStage::ReadLegacyLog,
                offset,
                seq,
                source: StorageError::new(
                    "decode legacy event",
                    seq.to_string(),
                    StorageErrorKind::Decode,
                    err.to_string(),
                )
                .with_source(err),
            }
        })?;
        let identity = legacy
            .event_identity()
            .map_err(|err| MigrationFailure::CorruptRecord {
                stage: MigrationStage::ReadLegacyLog,
                offset,
                seq,
                source: StorageError::new(
                    "compute legacy event identity",
                    seq.to_string(),
                    StorageErrorKind::Decode,
                    err.to_string(),
                )
                .with_source(err),
            })?;
        let durable = legacy.into_durable_event();
        let encoded_bytes =
            encode_event(&durable).map_err(|err| MigrationFailure::CorruptRecord {
                stage: MigrationStage::ReadLegacyLog,
                offset,
                seq,
                source: err,
            })?;
        records.push(LegacyEventRecord {
            seq,
            identity,
            encoded_bytes,
        });
        offset += record_total;
    }

    Ok((records, offset))
}

pub(crate) fn read_all_records(dir: &Path) -> Result<Vec<LegacyEventRecord>, MigrationFailure> {
    let (records, _) = read_records(dir, 0, usize::MAX)?;
    let mut by_seq = BTreeMap::new();
    for record in records {
        by_seq.insert(record.seq, record);
    }
    Ok(by_seq.into_values().collect())
}
