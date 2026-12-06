use neco_atproto_server_core::json::JsonValueExt;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::blob_store::FsBlobStore;
use crate::content_hash::{cid_multibase, sha256_hex, ContentHashFailure};
use crate::event_log::FileEventLogStore;
use crate::redb_store::RedbMetadataStore;
use crate::retention::RepositoryRetention;
use crate::storage_ports::{
    BlobMeta, BlobStore, EventLogStore, MemoryBlobStore, MemoryEventLogStore, MemoryMetadataStore,
    MetadataBatchOp, MetadataTableStats, PdsMetadataStore, StorageError, StorageErrorKind,
    StorageReadMetrics, PDS_STORAGE_SCHEMA_VERSION, TABLE_ACCOUNTS, TABLE_ACCOUNT_DELETION_TOKENS,
    TABLE_ACCOUNT_PREFERENCES, TABLE_ACCOUNT_TRANSITION_RECEIPTS, TABLE_ACTIVATION_EVENT_RECEIPTS,
    TABLE_BLOB_META, TABLE_DID_DOC_RECEIPTS, TABLE_HOSTING_ACTION_RECEIPTS,
    TABLE_INACTIVE_IMPORT_CANDIDATES, TABLE_JOURNALS, TABLE_MISSING_BLOB_SNAPSHOTS,
    TABLE_NOTIFICATIONS, TABLE_OAUTH_AUTH_CODES, TABLE_OAUTH_TOKENS, TABLE_PENDING_PLC_GENESES,
    TABLE_PENDING_PLC_UPDATES, TABLE_PLC_OPERATION_TOKENS, TABLE_REPO_HEADS, TABLE_REPO_RETENTION,
    TABLE_SESSIONS, TABLE_SIGNING_KEY_REFS,
};
use neco_atproto_core::Cid;
use neco_atproto_repo::blockstore::{
    BlockStore, BlockStoreError, FileBlockStore, MemoryBlockStore,
};
use neco_atproto_repo::mst::MstNodeDecoder;
use neco_atproto_repo::{CommitData, DagCborMstDecoder};
use neco_atproto_sync::{
    DurableAccountEventReceipt, DurableEventProof, DurableEventReceipt, PdsEventAuthScope,
    PdsEventCoverage, PdsEventCursor, PdsEventIdentity, PdsEventWitness, PdsSourceGeneration,
};
use necoherence::exact_json::JsonValue;
use serde::{Deserialize, Serialize};

pub const PDS_SCHEMA_VERSION: u32 = PDS_STORAGE_SCHEMA_VERSION;
pub const MAX_BLOCK_BYTES: usize = 16 * 1024 * 1024;
pub const JOURNAL_KEY_REPO: &str = "repo";
pub const JOURNAL_KEY_ACCOUNT: &str = "account";

#[derive(Debug)]
pub enum PersistenceFailure {
    Io {
        operation: &'static str,
        subject: String,
        detail: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    Database {
        operation: &'static str,
        subject: String,
        detail: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    DecodeFailure {
        operation: &'static str,
        subject: String,
        detail: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    UnsupportedSchemaVersion(u32),
    LimitExceeded(&'static str),
    CidMismatch {
        operation: &'static str,
        subject: String,
        detail: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    InconsistentHead(String),
    InconsistentJournal(String),
    Hash(ContentHashFailure),
    EventIdentity(neco_atproto_sync::PdsEventFailure),
}

impl PersistenceFailure {
    pub fn io(
        operation: &'static str,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self::Io {
            operation,
            subject: subject.into(),
            detail: detail.into(),
            source: None,
        }
    }

    pub fn io_with_source(
        operation: &'static str,
        subject: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Io {
            operation,
            subject: subject.into(),
            detail: source.to_string(),
            source: Some(Box::new(source)),
        }
    }

    pub fn decode(
        operation: &'static str,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self::DecodeFailure {
            operation,
            subject: subject.into(),
            detail: detail.into(),
            source: None,
        }
    }

    pub fn decode_with_source(
        operation: &'static str,
        subject: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::DecodeFailure {
            operation,
            subject: subject.into(),
            detail: source.to_string(),
            source: Some(Box::new(source)),
        }
    }

    pub fn cid_mismatch(
        operation: &'static str,
        subject: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self::CidMismatch {
            operation,
            subject: subject.into(),
            detail: detail.into(),
            source: None,
        }
    }

    pub fn operation(&self) -> &'static str {
        match self {
            Self::Io { operation, .. }
            | Self::Database { operation, .. }
            | Self::DecodeFailure { operation, .. }
            | Self::CidMismatch { operation, .. } => operation,
            Self::UnsupportedSchemaVersion(_) => "verify schema version",
            Self::LimitExceeded(_) => "check size limit",
            Self::InconsistentHead(_) => "verify repository head",
            Self::InconsistentJournal(_) => "verify transaction journal",
            Self::Hash(_) => "compute content hash",
            Self::EventIdentity(_) => "compute event identity",
        }
    }

    pub fn subject(&self) -> &str {
        match self {
            Self::Io { subject, .. }
            | Self::Database { subject, .. }
            | Self::DecodeFailure { subject, .. }
            | Self::CidMismatch { subject, .. } => subject,
            Self::UnsupportedSchemaVersion(_) => "schema_version",
            Self::LimitExceeded(subject) => subject,
            Self::InconsistentHead(_) => "repo_head",
            Self::InconsistentJournal(_) => "journal",
            Self::Hash(_) => "content_hash",
            Self::EventIdentity(_) => "event_identity",
        }
    }
}

impl From<StorageError> for PersistenceFailure {
    fn from(mut err: StorageError) -> Self {
        let source = err.take_source();
        match err.kind {
            StorageErrorKind::Io => Self::Io {
                operation: err.operation,
                subject: err.subject,
                detail: err.detail,
                source,
            },
            StorageErrorKind::Database | StorageErrorKind::Conflict => Self::Database {
                operation: err.operation,
                subject: err.subject,
                detail: err.detail,
                source,
            },
            StorageErrorKind::Decode => Self::DecodeFailure {
                operation: err.operation,
                subject: err.subject,
                detail: err.detail,
                source,
            },
            StorageErrorKind::CidMismatch => Self::CidMismatch {
                operation: err.operation,
                subject: err.subject,
                detail: err.detail,
                source,
            },
            StorageErrorKind::UnsupportedSchemaVersion(found) => {
                Self::UnsupportedSchemaVersion(found)
            }
        }
    }
}

impl core::fmt::Display for PersistenceFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io {
                operation,
                subject,
                detail,
                ..
            } => write!(
                formatter,
                "PDS data storage I/O failed during {operation} for {subject}: {detail}"
            ),
            Self::Database {
                operation,
                subject,
                detail,
                ..
            } => write!(
                formatter,
                "PDS metadata database failed during {operation} for {subject}: {detail}"
            ),
            Self::DecodeFailure {
                operation,
                subject,
                detail,
                ..
            } => write!(
                formatter,
                "PDS data decoding failed during {operation} for {subject}: {detail}"
            ),
            Self::UnsupportedSchemaVersion(found) => write!(
                formatter,
                "PDS data schema version {found} is unsupported; this version supports schema version {PDS_SCHEMA_VERSION}. Specify a new data directory with --data-dir."
            ),
            Self::LimitExceeded(subject) => {
                write!(formatter, "PDS data size limit exceeded for {subject}")
            }
            Self::CidMismatch {
                operation,
                subject,
                detail,
                ..
            } => write!(
                formatter,
                "PDS content CID mismatch during {operation} for {subject}: {detail}"
            ),
            Self::InconsistentHead(cause) => {
                write!(formatter, "PDS repository head is inconsistent: {cause}")
            }
            Self::InconsistentJournal(cause) => {
                write!(formatter, "PDS publication journal is inconsistent: {cause}")
            }
            Self::Hash(cause) => write!(formatter, "PDS content hash failed: {cause}"),
            Self::EventIdentity(cause) => write!(formatter, "PDS event Identity failed: {cause}"),
        }
    }
}

impl std::error::Error for PersistenceFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. }
            | Self::Database { source, .. }
            | Self::DecodeFailure { source, .. }
            | Self::CidMismatch { source, .. } => source
                .as_deref()
                .map(|err| err as &(dyn std::error::Error + 'static)),
            Self::Hash(cause) => Some(cause),
            Self::EventIdentity(cause) => Some(cause),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct SharedBlockStore {
    inner: Arc<Mutex<Box<dyn BlockStore + Send + Sync>>>,
}

impl SharedBlockStore {
    pub fn new(store: impl BlockStore + Send + Sync + 'static) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Box::new(store))),
        }
    }

    pub fn in_memory() -> Self {
        Self::new(MemoryBlockStore::new())
    }

    pub fn open_file(directory: impl AsRef<Path>) -> Result<Self, PersistenceFailure> {
        let dir = directory.as_ref();
        let store = FileBlockStore::new(dir).map_err(|err| {
            PersistenceFailure::io_with_source("open block store", dir.display().to_string(), err)
        })?;
        Ok(Self::new(store))
    }
}

impl std::fmt::Debug for SharedBlockStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedBlockStore").finish()
    }
}

impl BlockStore for SharedBlockStore {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| BlockStoreError::Io("shared block store mutex poisoned".to_owned()))?;
        guard.read_block(cid)
    }

    fn write_block(&mut self, cid: Cid, data: Vec<u8>) -> Result<(), BlockStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| BlockStoreError::Io("shared block store mutex poisoned".to_owned()))?;
        guard.write_block(cid, data)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBlock {
    pub codec: StoredBlockCodec,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoredBlockCodec {
    DagCbor,
    Raw,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoHead {
    pub did: String,
    pub revision: String,
    pub commit_cid: String,
    pub reachable_blocks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DurableRepoOp {
    Create {
        path: String,
        cid: String,
    },
    Update {
        path: String,
        prev_cid: String,
        cid: String,
    },
    Delete {
        path: String,
        prev_cid: String,
    },
}

impl From<neco_atproto_repo::RepoOp> for DurableRepoOp {
    fn from(value: neco_atproto_repo::RepoOp) -> Self {
        match value {
            neco_atproto_repo::RepoOp::Create { path, cid } => Self::Create {
                path,
                cid: cid.as_str().to_owned(),
            },
            neco_atproto_repo::RepoOp::Update {
                path,
                prev_cid,
                cid,
            } => Self::Update {
                path,
                prev_cid: prev_cid.as_str().to_owned(),
                cid: cid.as_str().to_owned(),
            },
            neco_atproto_repo::RepoOp::Delete { path, prev_cid } => Self::Delete {
                path,
                prev_cid: prev_cid.as_str().to_owned(),
            },
        }
    }
}

impl TryFrom<&DurableRepoOp> for neco_atproto_repo::RepoOp {
    type Error = PersistenceFailure;

    fn try_from(value: &DurableRepoOp) -> Result<Self, Self::Error> {
        Ok(match value {
            DurableRepoOp::Create { path, cid } => Self::Create {
                path: path.clone(),
                cid: Cid::new(cid).map_err(|err| {
                    PersistenceFailure::decode_with_source("decode repo op cid", cid, err)
                })?,
            },
            DurableRepoOp::Update {
                path,
                prev_cid,
                cid,
            } => Self::Update {
                path: path.clone(),
                prev_cid: Cid::new(prev_cid).map_err(|err| {
                    PersistenceFailure::decode_with_source("decode repo op prev cid", prev_cid, err)
                })?,
                cid: Cid::new(cid).map_err(|err| {
                    PersistenceFailure::decode_with_source("decode repo op cid", cid, err)
                })?,
            },
            DurableRepoOp::Delete { path, prev_cid } => Self::Delete {
                path: path.clone(),
                prev_cid: Cid::new(prev_cid).map_err(|err| {
                    PersistenceFailure::decode_with_source("decode repo op prev cid", prev_cid, err)
                })?,
            },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredNotification {
    pub recipient_did: String,
    pub uri: String,
    pub cid: String,
    pub actor_did: String,
    pub actor_handle: String,
    pub reason: String,
    pub reason_subject: Option<String>,
    pub record: Vec<u8>,
    pub indexed_at: String,
    pub is_read: bool,
}

impl StoredNotification {
    pub fn identity(&self) -> String {
        format!(
            "{}\u{1f}{}\u{1f}{}",
            self.recipient_did, self.reason, self.uri
        )
    }

    pub fn validate(&self) -> Result<(), PersistenceFailure> {
        if neco_atproto_core::Did::new(&self.recipient_did).is_err()
            || neco_atproto_core::Did::new(&self.actor_did).is_err()
            || neco_atproto_core::AtUri::new(&self.uri).is_err()
            || Cid::new(&self.cid).is_err()
            || self.actor_handle.is_empty()
            || self.reason != "reply"
            || self.indexed_at.is_empty()
            || self
                .reason_subject
                .as_ref()
                .is_some_and(|value| neco_atproto_core::AtUri::new(value).is_err())
            || self.record.is_empty()
            || crate::contracts::parse_exact_json_bytes(&self.record).is_err()
        {
            return Err(PersistenceFailure::decode(
                "validate notification",
                &self.uri,
                "stored notification is invalid",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableEvent {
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

impl DurableEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identity: PdsEventIdentity,
        generation: PdsSourceGeneration,
        cursor: PdsEventCursor,
        sequenced_at: String,
        kind: String,
        subject_revision: String,
        payload: Vec<u8>,
        ops: Vec<neco_atproto_repo::RepoOp>,
        repository_receipt: DurableEventReceipt,
        event_witness: PdsEventWitness,
        coverage: PdsEventCoverage,
        auth_scope: PdsEventAuthScope,
        capability_identity: String,
    ) -> Result<Self, PersistenceFailure> {
        let mut event = Self {
            binding_identity: String::new(),
            identity,
            generation,
            cursor,
            sequenced_at,
            kind,
            subject_revision,
            payload,
            ops: ops.into_iter().map(Into::into).collect(),
            proof: DurableEventProof::Repository(repository_receipt),
            event_witness,
            coverage,
            auth_scope,
            capability_identity,
        };
        event.binding_identity = event.compute_binding_identity()?;
        event.validate()?;
        Ok(event)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_account(
        identity: PdsEventIdentity,
        generation: PdsSourceGeneration,
        cursor: PdsEventCursor,
        sequenced_at: String,
        subject_revision: String,
        payload: Vec<u8>,
        account_receipt: DurableAccountEventReceipt,
        event_witness: PdsEventWitness,
        coverage: PdsEventCoverage,
        auth_scope: PdsEventAuthScope,
        capability_identity: String,
    ) -> Result<Self, PersistenceFailure> {
        let mut event = Self {
            binding_identity: String::new(),
            identity,
            generation,
            cursor,
            sequenced_at,
            kind: "#account".to_owned(),
            subject_revision,
            payload,
            ops: Vec::new(),
            proof: DurableEventProof::Account(account_receipt),
            event_witness,
            coverage,
            auth_scope,
            capability_identity,
        };
        event.binding_identity = event.compute_binding_identity()?;
        event.validate()?;
        Ok(event)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_identity(
        identity: PdsEventIdentity,
        generation: PdsSourceGeneration,
        cursor: PdsEventCursor,
        sequenced_at: String,
        subject_revision: String,
        payload: Vec<u8>,
        identity_receipt: neco_atproto_sync::DurableIdentityEventReceipt,
        event_witness: PdsEventWitness,
        coverage: PdsEventCoverage,
        auth_scope: PdsEventAuthScope,
        capability_identity: String,
    ) -> Result<Self, PersistenceFailure> {
        let mut event = Self {
            binding_identity: String::new(),
            identity,
            generation,
            cursor,
            sequenced_at,
            kind: "#identity".to_owned(),
            subject_revision,
            payload,
            ops: Vec::new(),
            proof: DurableEventProof::Identity(identity_receipt),
            event_witness,
            coverage,
            auth_scope,
            capability_identity,
        };
        event.binding_identity = event.compute_binding_identity()?;
        event.validate()?;
        Ok(event)
    }

    pub fn identity(&self) -> Result<String, neco_atproto_sync::PdsEventFailure> {
        self.identity.identity()
    }

    pub fn generation_identity(&self) -> &str {
        self.generation.generation_identity()
    }

    pub fn sequenced_at(&self) -> &str {
        &self.sequenced_at
    }

    pub fn cursor(&self) -> u64 {
        self.cursor.sequence()
    }

    pub fn subject_revision(&self) -> &str {
        &self.subject_revision
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn repository_receipt(&self) -> Option<&DurableEventReceipt> {
        match &self.proof {
            DurableEventProof::Repository(receipt) => Some(receipt),
            _ => None,
        }
    }

    pub fn proof(&self) -> &DurableEventProof {
        &self.proof
    }

    pub fn event_identity(&self) -> &PdsEventIdentity {
        &self.identity
    }

    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    pub(crate) fn payload_cid(&self) -> &str {
        self.identity.provenance().payload_cid()
    }

    pub(crate) fn proof_identity(&self) -> &str {
        self.proof.identity()
    }

    pub(crate) fn capability_identity(&self) -> &str {
        &self.capability_identity
    }

    pub fn repository_ops(&self) -> Result<Vec<neco_atproto_repo::RepoOp>, PersistenceFailure> {
        self.ops.iter().map(TryInto::try_into).collect()
    }

    pub fn event_witness(&self) -> &PdsEventWitness {
        &self.event_witness
    }

    pub fn validate(&self) -> Result<(), PersistenceFailure> {
        if self.payload.len() > MAX_BLOCK_BYTES {
            return Err(PersistenceFailure::LimitExceeded("event payload"));
        }
        let provenance = self.identity.provenance();
        validate_raw(provenance.payload_cid(), &self.payload)?;
        if self.binding_identity != self.compute_binding_identity()?
            || neco_atproto_core::Datetime::new(&self.sequenced_at).is_err()
            || provenance.source_generation_identity() != self.generation.generation_identity()
            || provenance.source_cursor() != self.cursor.sequence()
            || self.cursor.generation_identity() != self.generation.generation_identity()
            || self.cursor.namespace() != self.identity.namespace()
            || self.cursor.sequence() < self.generation.first_cursor()
            || provenance.event_kind() != self.kind
            || provenance.subject_revision() != self.subject_revision
            || self.coverage.generation_identity() != self.generation.generation_identity()
            || self.coverage.auth_scope() != &self.auth_scope
            || self.capability_identity.is_empty()
            || self.auth_scope.capability_identity() != self.capability_identity
        {
            return Err(PersistenceFailure::decode(
                "validate event",
                self.cursor.sequence().to_string(),
                "event provenance, generation, cursor, coverage, or authorization differs",
            ));
        }
        self.event_witness
            .verify_proof(&self.identity, &self.proof)
            .map_err(|error| {
                PersistenceFailure::decode(
                    "verify event witness",
                    self.cursor.sequence().to_string(),
                    format!("event Witness failed: {error}"),
                )
            })
    }

    fn compute_binding_identity(&self) -> Result<String, PersistenceFailure> {
        let mut ops_identity = Vec::new();
        for operation in &self.ops {
            let parts: Vec<&str> = match operation {
                DurableRepoOp::Create { path, cid } => vec!["create", path, cid],
                DurableRepoOp::Update {
                    path,
                    prev_cid,
                    cid,
                } => vec!["update", path, prev_cid, cid],
                DurableRepoOp::Delete { path, prev_cid } => vec!["delete", path, prev_cid],
            };
            for part in parts {
                ops_identity.extend_from_slice(&(part.len() as u64).to_be_bytes());
                ops_identity.extend_from_slice(part.as_bytes());
            }
        }
        let bytes = [
            self.identity
                .identity()
                .map_err(PersistenceFailure::EventIdentity)?,
            self.generation.generation_identity().to_owned(),
            self.cursor.sequence().to_string(),
            self.sequenced_at.clone(),
            self.kind.clone(),
            self.subject_revision.clone(),
            self.identity.provenance().payload_cid().to_owned(),
            sha256_hex(&ops_identity).map_err(PersistenceFailure::Hash)?,
            self.proof.identity().to_owned(),
            self.event_witness.identity().to_owned(),
            self.coverage
                .identity()
                .map_err(PersistenceFailure::EventIdentity)?,
            self.auth_scope.binding_identity(),
            self.capability_identity.clone(),
        ]
        .join("\u{1f}");
        sha256_hex(bytes.as_bytes()).map_err(PersistenceFailure::Hash)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JournalStage {
    Prepared,
    Published,
    EventAppended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetentionScope {
    FullClosure,
    DeltaBlocks,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoTransactionJournal {
    pub identity: String,
    pub did: String,
    pub old_head: Option<RepoHead>,
    pub new_head: RepoHead,
    pub block_cids: BTreeSet<String>,
    pub blob_cids: BTreeSet<String>,
    pub retention_scope: RetentionScope,
    pub notifications: BTreeMap<String, Vec<StoredNotification>>,
    pub event: DurableEvent,
    pub stage: JournalStage,
}

impl RepoTransactionJournal {
    pub fn validate_with_stores(
        &self,
        blocks: &dyn BlockStore,
        blobs: &dyn BlobStore,
    ) -> Result<(), PersistenceFailure> {
        if self.did != self.new_head.did {
            return Err(PersistenceFailure::InconsistentJournal(
                "journal DID differs from new head".to_owned(),
            ));
        }
        for cid_str in &self.block_cids {
            let cid = Cid::new(cid_str).map_err(|_| {
                PersistenceFailure::InconsistentJournal(format!(
                    "journal block CID is invalid: {cid_str}"
                ))
            })?;
            let bytes = blocks
                .read_block(&cid)
                .map_err(|err| {
                    PersistenceFailure::io_with_source("read journal block", cid_str, err)
                })?
                .ok_or_else(|| {
                    PersistenceFailure::InconsistentJournal(format!(
                        "journal block is absent from block store: {cid_str}"
                    ))
                })?;
            validate_block(
                cid_str,
                &StoredBlock {
                    codec: StoredBlockCodec::DagCbor,
                    bytes,
                },
            )?;
        }
        for cid_str in &self.blob_cids {
            if !blobs.has_blob(cid_str)? {
                return Err(PersistenceFailure::InconsistentJournal(format!(
                    "journal blob is absent from blob store: {cid_str}"
                )));
            }
        }
        for (recipient_did, notifications) in &self.notifications {
            if neco_atproto_core::Did::new(recipient_did).is_err()
                || notifications.iter().any(|notification| {
                    notification.recipient_did != *recipient_did || notification.validate().is_err()
                })
            {
                return Err(PersistenceFailure::InconsistentJournal(
                    "journal notifications are invalid".to_owned(),
                ));
            }
        }
        if let Some(old_head) = &self.old_head {
            if old_head.did != self.did {
                return Err(PersistenceFailure::InconsistentJournal(
                    "old head DID differs from journal".to_owned(),
                ));
            }
        }
        let commit_cid = Cid::new(&self.new_head.commit_cid).map_err(|_| {
            PersistenceFailure::InconsistentJournal("new commit CID is invalid".to_owned())
        })?;
        let commit_bytes = blocks
            .read_block(&commit_cid)
            .map_err(|err| {
                PersistenceFailure::io_with_source(
                    "read journal commit block",
                    &self.new_head.commit_cid,
                    err,
                )
            })?
            .ok_or_else(|| {
                PersistenceFailure::InconsistentJournal(
                    "new commit block is absent from block store".to_owned(),
                )
            })?;
        let commit = CommitData::decode(&commit_bytes).map_err(|error| {
            PersistenceFailure::InconsistentJournal(format!("new commit decode failed: {error}"))
        })?;
        let expected_prev = self.old_head.as_ref().map(|head| head.commit_cid.as_str());
        if commit.prev().map(Cid::as_str) != expected_prev {
            return Err(PersistenceFailure::InconsistentJournal(
                "new commit prev differs from old head".to_owned(),
            ));
        }
        self.event.validate()?;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountJournalStage {
    Prepared,
    Published,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationEventReceipt {
    receipt_identity: String,
    transition_request_identity: String,
    did: String,
    generation_identity: String,
    first_cursor: u64,
    event_identities: Vec<String>,
    identity_authority_revision: String,
    account_availability_revision: u64,
    commit_cid: String,
}

impl ActivationEventReceipt {
    pub(crate) fn verify(
        transition: &crate::account::AccountTransitionReceipt,
        authority_receipt: &[u8],
        events: &[DurableEvent],
    ) -> Result<Self, PersistenceFailure> {
        if !matches!(
            transition.action(),
            crate::account::AccountTransitionAction::Activate
        ) || events.len() != 3
            || events
                .iter()
                .map(DurableEvent::kind)
                .ne(["#identity", "#account", "#commit"])
            || events.windows(2).any(|pair| {
                pair[1].cursor() != pair[0].cursor() + 1
                    || pair[1].generation_identity() != pair[0].generation_identity()
            })
        {
            return Err(PersistenceFailure::InconsistentJournal(
                "activation event sequence differs".to_owned(),
            ));
        }
        let authority: serde_json::Value =
            serde_json::from_slice(authority_receipt).map_err(|error| {
                PersistenceFailure::decode_with_source(
                    "decode activation authority",
                    transition.request_identity(),
                    error,
                )
            })?;
        let authority_revision = authority
            .get("documentRevision")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                PersistenceFailure::InconsistentJournal(
                    "activation authority revision is absent".to_owned(),
                )
            })?;
        let did = transition.availability().receipt().did();
        let commit = events[2].repository_receipt().ok_or_else(|| {
            PersistenceFailure::InconsistentJournal(
                "activation repository receipt is absent".to_owned(),
            )
        })?;
        transition
            .verify_publication(&events[1])
            .map_err(|error| PersistenceFailure::InconsistentJournal(error.to_string()))?;
        if events[0].subject_revision() != authority_revision
            || events[1].subject_revision() != transition.result_observation_revision().to_string()
            || transition.publication_authority_receipt() != Some(authority_receipt)
            || match events[0].proof() {
                DurableEventProof::Identity(receipt) => receipt.did() != did,
                _ => true,
            }
            || match events[1].proof() {
                DurableEventProof::Account(receipt) => receipt.did() != did,
                _ => true,
            }
        {
            return Err(PersistenceFailure::InconsistentJournal(
                "activation authority, account, or DID binding differs".to_owned(),
            ));
        }
        let mut receipt = Self {
            receipt_identity: String::new(),
            transition_request_identity: transition.request_identity().to_owned(),
            did: did.to_owned(),
            generation_identity: events[0].generation_identity().to_owned(),
            first_cursor: events[0].cursor(),
            event_identities: events
                .iter()
                .map(|event| event.identity().map_err(PersistenceFailure::EventIdentity))
                .collect::<Result<_, _>>()?,
            identity_authority_revision: authority_revision.to_owned(),
            account_availability_revision: transition.result_observation_revision(),
            commit_cid: commit.subject_identity().to_owned(),
        };
        receipt.receipt_identity = receipt.compute_identity()?;
        Ok(receipt)
    }

    fn compute_identity(&self) -> Result<String, PersistenceFailure> {
        let mut parts = vec![
            "activation-event-receipt-v1".to_owned(),
            self.transition_request_identity.clone(),
            self.did.clone(),
            self.generation_identity.clone(),
            self.first_cursor.to_string(),
            self.identity_authority_revision.clone(),
            self.account_availability_revision.to_string(),
            self.commit_cid.clone(),
        ];
        parts.extend(self.event_identities.iter().cloned());
        sha256_hex(parts.join("\u{1f}").as_bytes()).map_err(PersistenceFailure::Hash)
    }

    pub fn identity(&self) -> &str {
        &self.receipt_identity
    }

    pub fn transition_request_identity(&self) -> &str {
        &self.transition_request_identity
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    pub(crate) fn wire_value(&self) -> JsonValue {
        JsonValue::Obj(vec![
            (
                "receiptIdentity".to_owned(),
                JsonValue::Str(self.receipt_identity.clone()),
            ),
            (
                "transitionRequestIdentity".to_owned(),
                JsonValue::Str(self.transition_request_identity.clone()),
            ),
            ("did".to_owned(), JsonValue::Str(self.did.clone())),
            (
                "generationIdentity".to_owned(),
                JsonValue::Str(self.generation_identity.clone()),
            ),
            (
                "firstCursor".to_owned(),
                JsonValue::Num((self.first_cursor).into()),
            ),
            (
                "eventIdentities".to_owned(),
                JsonValue::Arr(
                    self.event_identities
                        .iter()
                        .cloned()
                        .map(JsonValue::Str)
                        .collect(),
                ),
            ),
            (
                "identityAuthorityRevision".to_owned(),
                JsonValue::Str(self.identity_authority_revision.clone()),
            ),
            (
                "accountAvailabilityRevision".to_owned(),
                JsonValue::Num((self.account_availability_revision).into()),
            ),
            (
                "commitCid".to_owned(),
                JsonValue::Str(self.commit_cid.clone()),
            ),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTransitionJournal {
    receipt: crate::account::AccountTransitionReceipt,
    did: String,
    account_bytes: Vec<u8>,
    authority_receipt: Vec<u8>,
    events: Vec<DurableEvent>,
    activation_receipt: Option<ActivationEventReceipt>,
    #[serde(default)]
    revoked_oauth_tokens: Vec<String>,
    #[serde(default)]
    revoked_oauth_auth_codes: Vec<String>,
    stage: AccountJournalStage,
}

impl AccountTransitionJournal {
    pub(crate) fn new(
        mut receipt: crate::account::AccountTransitionReceipt,
        did: String,
        account_bytes: Vec<u8>,
        authority_receipt: Vec<u8>,
        events: Vec<DurableEvent>,
        revoked_sessions: BTreeMap<String, Vec<u8>>,
    ) -> Result<Self, PersistenceFailure> {
        let capability_identity = crate::account::authorize_account_event(
            receipt.previous_availability(),
            receipt.availability(),
        )
        .map_err(|error| PersistenceFailure::InconsistentJournal(error.to_string()))?
        .identity()
        .map_err(|error| PersistenceFailure::InconsistentJournal(error.to_string()))?;
        let account_event = events
            .iter()
            .find(|event| event.kind() == "#account")
            .ok_or_else(|| {
                PersistenceFailure::InconsistentJournal(
                    "account journal event is absent".to_owned(),
                )
            })?;
        receipt
            .bind_publication(
                account_bytes.clone(),
                authority_receipt.clone(),
                account_event,
                capability_identity,
                revoked_sessions,
            )
            .map_err(|error| PersistenceFailure::InconsistentJournal(error.to_string()))?;
        let activation_receipt = if matches!(
            receipt.action(),
            crate::account::AccountTransitionAction::Activate
        ) {
            Some(ActivationEventReceipt::verify(
                &receipt,
                &authority_receipt,
                &events,
            )?)
        } else {
            None
        };
        let journal = Self {
            receipt,
            did,
            account_bytes,
            authority_receipt,
            events,
            activation_receipt,
            revoked_oauth_tokens: Vec::new(),
            revoked_oauth_auth_codes: Vec::new(),
            stage: AccountJournalStage::Prepared,
        };
        journal.validate()?;
        Ok(journal)
    }

    pub(crate) fn with_revoked_oauth(
        mut self,
        revoked_oauth_tokens: Vec<String>,
        revoked_oauth_auth_codes: Vec<String>,
    ) -> Result<Self, PersistenceFailure> {
        self.revoked_oauth_tokens = revoked_oauth_tokens;
        self.revoked_oauth_auth_codes = revoked_oauth_auth_codes;
        self.validate()?;
        Ok(self)
    }

    pub(crate) fn did(&self) -> &str {
        &self.did
    }

    pub(crate) fn account_bytes(&self) -> &[u8] {
        &self.account_bytes
    }

    pub(crate) fn authority_receipt(&self) -> &[u8] {
        &self.authority_receipt
    }

    pub(crate) fn events(&self) -> &[DurableEvent] {
        &self.events
    }

    pub(crate) fn receipt(&self) -> &crate::account::AccountTransitionReceipt {
        &self.receipt
    }

    pub(crate) fn revoked_sessions(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.receipt.revoked_sessions()
    }

    pub(crate) fn revoked_oauth_tokens(&self) -> &[String] {
        &self.revoked_oauth_tokens
    }

    pub(crate) fn revoked_oauth_auth_codes(&self) -> &[String] {
        &self.revoked_oauth_auth_codes
    }

    pub(crate) fn deletion_token_identity(&self) -> Option<&str> {
        self.receipt.deletion_token_identity()
    }

    pub(crate) fn activation_receipt(&self) -> Option<&ActivationEventReceipt> {
        self.activation_receipt.as_ref()
    }

    pub(crate) fn stage(&self) -> AccountJournalStage {
        self.stage
    }

    pub(crate) fn set_stage(&mut self, stage: AccountJournalStage) {
        self.stage = stage;
    }

    pub fn validate(&self) -> Result<(), PersistenceFailure> {
        self.receipt
            .validate()
            .map_err(|error| PersistenceFailure::InconsistentJournal(error.to_string()))?;
        if self.receipt.request_identity().is_empty() || self.authority_receipt.is_empty() {
            return Err(PersistenceFailure::InconsistentJournal(
                "account request Identity is absent".to_owned(),
            ));
        }
        validate_account(&self.did, &self.account_bytes)?;
        validate_account_authority_receipt(
            &self.did,
            &self.account_bytes,
            &self.authority_receipt,
        )?;
        if self.events.is_empty() {
            return Err(PersistenceFailure::InconsistentJournal(
                "account journal events are absent".to_owned(),
            ));
        }
        for event in &self.events {
            event.validate()?;
            let subject_matches = match (event.kind(), event.proof()) {
                ("#identity", DurableEventProof::Identity(receipt)) => receipt.did() == self.did,
                ("#account", DurableEventProof::Account(receipt)) => receipt.did() == self.did,
                ("#commit", DurableEventProof::Repository(_)) => {
                    neco_atproto_repo::import_repo(event.payload())
                        .is_ok_and(|(_, commit, _)| commit.did().as_str() == self.did)
                }
                _ => false,
            };
            if !subject_matches {
                return Err(PersistenceFailure::InconsistentJournal(
                    "account journal event subject differs".to_owned(),
                ));
            }
        }
        let expected_kinds: &[&str] = if matches!(
            self.receipt.action(),
            crate::account::AccountTransitionAction::Activate
        ) {
            &["#identity", "#account", "#commit"]
        } else {
            &["#account"]
        };
        if self.events.len() != expected_kinds.len()
            || self
                .events
                .iter()
                .map(DurableEvent::kind)
                .ne(expected_kinds.iter().copied())
            || self.events.windows(2).any(|events| {
                events[1].cursor() != events[0].cursor() + 1
                    || events[1].generation_identity() != events[0].generation_identity()
            })
        {
            return Err(PersistenceFailure::InconsistentJournal(
                "account journal event sequence differs".to_owned(),
            ));
        }
        match (self.receipt.action(), self.activation_receipt.as_ref()) {
            (crate::account::AccountTransitionAction::Activate, Some(receipt)) => {
                let verified = ActivationEventReceipt::verify(
                    &self.receipt,
                    &self.authority_receipt,
                    &self.events,
                )?;
                if receipt != &verified {
                    return Err(PersistenceFailure::InconsistentJournal(
                        "activation event receipt differs".to_owned(),
                    ));
                }
            }
            (crate::account::AccountTransitionAction::Activate, None) | (_, Some(_)) => {
                return Err(PersistenceFailure::InconsistentJournal(
                    "activation event receipt presence differs".to_owned(),
                ));
            }
            (_, None) => {}
        }
        let account_event = self
            .events
            .iter()
            .find(|event| event.kind() == "#account")
            .ok_or_else(|| {
                PersistenceFailure::InconsistentJournal("account event is absent".to_owned())
            })?;
        self.receipt
            .verify_publication(account_event)
            .map_err(|error| PersistenceFailure::InconsistentJournal(error.to_string()))?;
        let did = neco_atproto_core::Did::new(&self.did).map_err(|_| {
            PersistenceFailure::InconsistentJournal("account journal DID is invalid".to_owned())
        })?;
        let stored: serde_json::Value =
            serde_json::from_slice(&self.account_bytes).map_err(|error| {
                PersistenceFailure::decode_with_source("decode journal account", &self.did, error)
            })?;
        let stored_availability: crate::account::AccountAvailability =
            serde_json::from_value(stored.get("availability").cloned().ok_or_else(|| {
                PersistenceFailure::InconsistentJournal(
                    "account journal availability is absent".to_owned(),
                )
            })?)
            .map_err(|error| {
                PersistenceFailure::decode_with_source(
                    "decode journal availability",
                    &self.did,
                    error,
                )
            })?;
        let expected_payload = neco_atproto_sync::encode_account_event(
            account_event.cursor(),
            &did,
            account_event.sequenced_at(),
            self.receipt.availability().is_available(),
            self.receipt
                .availability()
                .status()
                .map(crate::account::PreservedAccountStatus::as_wire),
        )
        .map_err(|error| {
            PersistenceFailure::InconsistentJournal(format!(
                "account event encoding failed: {error:?}"
            ))
        })?;
        if self.receipt.previous_availability().receipt().did() != self.did
            || self.receipt.availability().receipt().did() != self.did
            || stored_availability != *self.receipt.availability()
            || account_event.subject_revision()
                != self.receipt.result_observation_revision().to_string()
            || account_event.payload() != expected_payload
            || account_event.event_identity().provenance().source_cursor() != account_event.cursor()
            || self.receipt.publication_account_bytes() != Some(self.account_bytes.as_slice())
            || self.receipt.publication_authority_receipt()
                != Some(self.authority_receipt.as_slice())
        {
            return Err(PersistenceFailure::InconsistentJournal(
                "account transition receipt, state, or event differs".to_owned(),
            ));
        }
        let credentials_revoked = stored
            .get("credentialsRevoked")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        match self.receipt.action() {
            crate::account::AccountTransitionAction::Delete { .. } => {
                if !credentials_revoked {
                    return Err(PersistenceFailure::InconsistentJournal(
                        "account deletion does not revoke credentials and sessions".to_owned(),
                    ));
                }
                for (key, bytes) in self.revoked_sessions() {
                    validate_session(bytes)?;
                    let session =
                        crate::contracts::parse_exact_json_bytes(bytes).map_err(|error| {
                            PersistenceFailure::decode(
                                "decode revoked session",
                                key,
                                format!("session: {error:?}"),
                            )
                        })?;
                    if key.is_empty()
                        || session
                            .get("did")
                            .and_then(necoherence::exact_json::JsonValue::as_str)
                            != Some(self.did())
                    {
                        return Err(PersistenceFailure::InconsistentJournal(
                            "account deletion session inventory differs from the account"
                                .to_owned(),
                        ));
                    }
                }
            }
            _ if credentials_revoked || self.revoked_sessions().next().is_some() => {
                return Err(PersistenceFailure::InconsistentJournal(
                    "non-delete transition revokes credentials or sessions".to_owned(),
                ));
            }
            _ => {}
        }
        if matches!(
            self.receipt.action(),
            crate::account::AccountTransitionAction::Activate
        ) && (!self.revoked_oauth_tokens.is_empty() || !self.revoked_oauth_auth_codes.is_empty())
        {
            return Err(PersistenceFailure::InconsistentJournal(
                "activation transition revokes OAuth credentials".to_owned(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlcGenesisStage {
    Prepared,
    Submitted,
    Observed,
    KeyBound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPlcGenesis {
    pub did: String,
    pub handle: String,
    pub pds_endpoint: String,
    pub rotation_did_key: String,
    pub preparation_identity: String,
    pub repository_did_key: String,
    pub signature: String,
    pub stage: PlcGenesisStage,
    pub bound_key_identity: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPlcUpdate {
    pub did: String,
    pub operation: serde_json::Value,
    pub cid: String,
    pub previous_cid: String,
}

pub(crate) fn pending_genesis_operation(
    intent: &PendingPlcGenesis,
) -> Result<
    neco_atproto_identity::plc::SignedPlcOperation,
    neco_atproto_identity::failure::IdentityFailure,
> {
    neco_atproto_identity::plc::SignedPlcOperation::decode_genesis(
        serde_json::json!({
            "type": "plc_operation",
            "rotationKeys": [intent.rotation_did_key],
            "verificationMethods": {"atproto": intent.repository_did_key},
            "alsoKnownAs": [format!("at://{}", intent.handle)],
            "services": {"atproto_pds": {
                "type": "AtprotoPersonalDataServer",
                "endpoint": intent.pds_endpoint,
            }},
            "prev": null,
            "sig": intent.signature,
        }),
        "pds-pending-genesis",
    )
}

#[derive(Clone)]
pub struct PersistentStateStore {
    metadata: Arc<dyn PdsMetadataStore>,
    blobs: Arc<dyn BlobStore>,
    events: Arc<dyn EventLogStore>,
    blocks: SharedBlockStore,
    directory: Option<PathBuf>,
}

impl std::fmt::Debug for PersistentStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistentStateStore")
            .field("directory", &self.directory)
            .finish()
    }
}

impl PersistentStateStore {
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, PersistenceFailure> {
        let directory = directory.as_ref().to_path_buf();
        fs::create_dir_all(&directory).map_err(|err| {
            PersistenceFailure::io_with_source(
                "create storage directory",
                directory.display().to_string(),
                err,
            )
        })?;
        reject_symlink(&directory)?;
        let metadata: Arc<dyn PdsMetadataStore> = Arc::new(RedbMetadataStore::open(&directory)?);
        let blobs: Arc<dyn BlobStore> = Arc::new(FsBlobStore::open(directory.join("blobs"))?);
        let events: Arc<dyn EventLogStore> =
            Arc::new(FileEventLogStore::open(directory.join("events"))?);
        let blocks = SharedBlockStore::open_file(directory.join("repository-blocks"))?;
        let mut store = Self {
            metadata,
            blobs,
            events,
            blocks,
            directory: Some(directory.clone()),
        };
        store.ensure_event_generation(&directory)?;
        store.recover()?;
        Ok(store)
    }

    pub fn in_memory() -> Self {
        let generation = new_event_generation_identity(Path::new("memory"))
            .unwrap_or_else(|_| "memory-generation-v1".to_owned());
        let metadata: Arc<dyn PdsMetadataStore> =
            Arc::new(MemoryMetadataStore::with_generation(generation));
        let blobs: Arc<dyn BlobStore> = Arc::new(MemoryBlobStore::new());
        let events: Arc<dyn EventLogStore> = Arc::new(MemoryEventLogStore::new());
        let blocks = SharedBlockStore::in_memory();
        Self {
            metadata,
            blobs,
            events,
            blocks,
            directory: None,
        }
    }

    pub fn from_parts(
        metadata: Arc<dyn PdsMetadataStore>,
        blobs: Arc<dyn BlobStore>,
        events: Arc<dyn EventLogStore>,
        blocks: SharedBlockStore,
    ) -> Result<Self, PersistenceFailure> {
        let mut store = Self {
            metadata,
            blobs,
            events,
            blocks,
            directory: None,
        };
        store.ensure_event_generation(Path::new("memory"))?;
        store.recover()?;
        Ok(store)
    }

    fn ensure_event_generation(&self, label: &Path) -> Result<(), PersistenceFailure> {
        let current = self.metadata.event_generation_identity()?;
        if current.is_empty() {
            let generation = match self.list_events_since(0, 1)?.into_iter().next() {
                Some(event) => event.generation_identity().to_owned(),
                None => new_event_generation_identity(label)?,
            };
            self.metadata.set_event_generation_identity(&generation)?;
        }
        Ok(())
    }

    pub fn metadata(&self) -> &Arc<dyn PdsMetadataStore> {
        &self.metadata
    }

    pub fn blobs(&self) -> &Arc<dyn BlobStore> {
        &self.blobs
    }

    pub fn events(&self) -> &Arc<dyn EventLogStore> {
        &self.events
    }

    pub fn blocks(&self) -> &SharedBlockStore {
        &self.blocks
    }

    pub fn directory(&self) -> Option<&Path> {
        self.directory.as_deref()
    }

    pub fn repository_blocks_directory(&self) -> Option<PathBuf> {
        self.directory.as_ref().map(|d| d.join("repository-blocks"))
    }

    pub fn schema_version(&self) -> Result<u32, PersistenceFailure> {
        Ok(self.metadata.schema_version()?)
    }

    pub fn event_generation_identity(&self) -> Result<String, PersistenceFailure> {
        Ok(self.metadata.event_generation_identity()?)
    }

    pub fn read_metrics(&self) -> StorageReadMetrics {
        self.metadata.read_metrics()
    }

    pub fn inspect_stats(&self) -> Result<MetadataTableStats, PersistenceFailure> {
        Ok(self.metadata.inspect_stats()?)
    }

    pub fn get_account(&self, did: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        Ok(self.metadata.get_kv(TABLE_ACCOUNTS, did)?)
    }

    pub fn put_account(
        &self,
        did: &str,
        handle: &str,
        bytes: &[u8],
    ) -> Result<(), PersistenceFailure> {
        self.metadata.put_account_with_handle(did, handle, bytes)?;
        Ok(())
    }

    pub fn delete_account(&self, did: &str, handle: &str) -> Result<(), PersistenceFailure> {
        self.metadata.delete_account_with_handle(did, handle)?;
        Ok(())
    }

    pub fn all_accounts(&self) -> Result<Vec<(String, Vec<u8>)>, PersistenceFailure> {
        Ok(self.metadata.list_kv(TABLE_ACCOUNTS)?)
    }

    pub fn resolve_handle(&self, handle: &str) -> Result<Option<String>, PersistenceFailure> {
        Ok(self.metadata.resolve_handle(handle)?)
    }

    pub fn get_session(&self, token_hash: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        Ok(self.metadata.get_kv(TABLE_SESSIONS, token_hash)?)
    }

    pub fn put_session(&self, token_hash: &str, bytes: &[u8]) -> Result<(), PersistenceFailure> {
        let did = extract_session_did(bytes);
        if let Some(did) = did {
            self.metadata.put_session_for_did(&did, token_hash, bytes)?;
        } else {
            self.metadata.put_kv(TABLE_SESSIONS, token_hash, bytes)?;
        }
        Ok(())
    }

    pub fn put_session_pair(
        &self,
        first_hash: &str,
        first: &[u8],
        second_hash: &str,
        second: &[u8],
    ) -> Result<(), PersistenceFailure> {
        let mut ops = vec![
            MetadataBatchOp::Put {
                table: TABLE_SESSIONS,
                key: first_hash.to_owned(),
                value: first.to_vec(),
            },
            MetadataBatchOp::Put {
                table: TABLE_SESSIONS,
                key: second_hash.to_owned(),
                value: second.to_vec(),
            },
        ];
        if let Some(did) = extract_session_did(first) {
            ops.push(MetadataBatchOp::PutSessionIndex {
                did,
                token_hash: first_hash.to_owned(),
            });
        }
        if let Some(did) = extract_session_did(second) {
            ops.push(MetadataBatchOp::PutSessionIndex {
                did,
                token_hash: second_hash.to_owned(),
            });
        }
        self.metadata.apply_batch(&ops)?;
        Ok(())
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<(), PersistenceFailure> {
        self.metadata.delete_session(token_hash)?;
        Ok(())
    }

    pub fn delete_sessions_for_did(&self, did: &str) -> Result<usize, PersistenceFailure> {
        Ok(self.metadata.delete_sessions_for_did(did)?)
    }

    pub fn session_hashes_for_did(&self, did: &str) -> Result<Vec<String>, PersistenceFailure> {
        Ok(self.metadata.list_session_hashes_for_did(did)?)
    }

    pub fn sessions_for_did(
        &self,
        did: &str,
    ) -> Result<BTreeMap<String, Vec<u8>>, PersistenceFailure> {
        let hashes = self.metadata.list_session_hashes_for_did(did)?;
        let mut out = BTreeMap::new();
        for hash in hashes {
            if let Some(bytes) = self.metadata.get_kv(TABLE_SESSIONS, &hash)? {
                out.insert(hash, bytes);
            }
        }
        Ok(out)
    }

    pub fn get_preferences(&self, did: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        Ok(self.metadata.get_kv(TABLE_ACCOUNT_PREFERENCES, did)?)
    }

    pub fn put_preferences(&self, did: &str, bytes: &[u8]) -> Result<(), PersistenceFailure> {
        self.metadata
            .put_kv(TABLE_ACCOUNT_PREFERENCES, did, bytes)?;
        Ok(())
    }

    pub fn get_repo_head(&self, did: &str) -> Result<Option<RepoHead>, PersistenceFailure> {
        self.get_json(TABLE_REPO_HEADS, did, "decode repo head")
    }

    pub fn put_repo_head(&self, did: &str, head: &RepoHead) -> Result<(), PersistenceFailure> {
        self.put_json(TABLE_REPO_HEADS, did, head, "encode repo head")
    }

    pub fn all_repo_heads(&self) -> Result<BTreeMap<String, RepoHead>, PersistenceFailure> {
        self.list_json_map(TABLE_REPO_HEADS, "decode repo head")
    }

    pub fn put_blob(
        &self,
        cid: &str,
        data: &[u8],
        mime: Option<&str>,
    ) -> Result<(), PersistenceFailure> {
        self.blobs.put_blob(cid, data)?;
        let meta = BlobMeta {
            cid: cid.to_owned(),
            mime: mime.unwrap_or("application/octet-stream").to_owned(),
            size: data.len() as u64,
        };
        self.put_json(TABLE_BLOB_META, cid, &meta, "encode blob meta")
    }

    pub fn get_blob(&self, cid: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        Ok(self.blobs.get_blob(cid)?)
    }

    pub fn has_blob(&self, cid: &str) -> Result<bool, PersistenceFailure> {
        Ok(self.blobs.has_blob(cid)?)
    }

    pub fn delete_blob(&self, cid: &str) -> Result<(), PersistenceFailure> {
        self.blobs.delete_blob(cid)?;
        self.metadata.delete_kv(TABLE_BLOB_META, cid)?;
        Ok(())
    }

    pub fn get_notifications(
        &self,
        recipient_did: &str,
    ) -> Result<Vec<StoredNotification>, PersistenceFailure> {
        Ok(self
            .get_json(TABLE_NOTIFICATIONS, recipient_did, "decode notifications")?
            .unwrap_or_default())
    }

    pub fn append_notifications(
        &self,
        recipient_did: &str,
        items: &[StoredNotification],
    ) -> Result<(), PersistenceFailure> {
        if items.is_empty() {
            return Ok(());
        }
        let mut existing = self.get_notifications(recipient_did)?;
        existing.extend_from_slice(items);
        self.put_json(
            TABLE_NOTIFICATIONS,
            recipient_did,
            &existing,
            "encode notifications",
        )
    }

    pub fn get_inactive_import_candidate(
        &self,
        did: &str,
    ) -> Result<Option<crate::inactive_import::InactiveImportCandidate>, PersistenceFailure> {
        self.get_json(
            TABLE_INACTIVE_IMPORT_CANDIDATES,
            did,
            "decode inactive import candidate",
        )
    }

    pub fn put_inactive_import_candidate(
        &self,
        did: &str,
        candidate: &crate::inactive_import::InactiveImportCandidate,
    ) -> Result<(), PersistenceFailure> {
        self.put_json(
            TABLE_INACTIVE_IMPORT_CANDIDATES,
            did,
            candidate,
            "encode inactive import candidate",
        )
    }

    pub fn get_missing_blob_snapshot(
        &self,
        did: &str,
    ) -> Result<Option<crate::inactive_import::MissingBlobInventorySnapshot>, PersistenceFailure>
    {
        self.get_json(
            TABLE_MISSING_BLOB_SNAPSHOTS,
            did,
            "decode missing blob snapshot",
        )
    }

    pub fn put_missing_blob_snapshot(
        &self,
        did: &str,
        snapshot: &crate::inactive_import::MissingBlobInventorySnapshot,
    ) -> Result<(), PersistenceFailure> {
        self.put_json(
            TABLE_MISSING_BLOB_SNAPSHOTS,
            did,
            snapshot,
            "encode missing blob snapshot",
        )
    }

    pub fn get_signing_key_reference(
        &self,
        did: &str,
    ) -> Result<Option<String>, PersistenceFailure> {
        let Some(bytes) = self.metadata.get_kv(TABLE_SIGNING_KEY_REFS, did)? else {
            return Ok(None);
        };
        String::from_utf8(bytes).map(Some).map_err(|err| {
            PersistenceFailure::decode_with_source("decode signing key ref", did, err)
        })
    }

    pub fn put_signing_key_reference(
        &self,
        did: &str,
        key_ref: &str,
    ) -> Result<(), PersistenceFailure> {
        self.metadata
            .put_kv(TABLE_SIGNING_KEY_REFS, did, key_ref.as_bytes())?;
        Ok(())
    }

    pub fn all_signing_key_references(
        &self,
    ) -> Result<BTreeMap<String, String>, PersistenceFailure> {
        let mut out = BTreeMap::new();
        for (k, v) in self.metadata.list_kv(TABLE_SIGNING_KEY_REFS)? {
            let s = String::from_utf8(v).map_err(|err| {
                PersistenceFailure::decode_with_source("decode signing key ref", &k, err)
            })?;
            out.insert(k, s);
        }
        Ok(out)
    }

    pub fn get_did_document_receipt(
        &self,
        did: &str,
    ) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        Ok(self.metadata.get_kv(TABLE_DID_DOC_RECEIPTS, did)?)
    }

    pub fn put_did_document_receipt(
        &self,
        did: &str,
        bytes: &[u8],
    ) -> Result<(), PersistenceFailure> {
        self.metadata.put_kv(TABLE_DID_DOC_RECEIPTS, did, bytes)?;
        Ok(())
    }

    pub fn all_did_document_receipts(
        &self,
    ) -> Result<BTreeMap<String, Vec<u8>>, PersistenceFailure> {
        Ok(self
            .metadata
            .list_kv(TABLE_DID_DOC_RECEIPTS)?
            .into_iter()
            .collect())
    }

    pub fn get_pending_plc_genesis(
        &self,
        handle: &str,
    ) -> Result<Option<PendingPlcGenesis>, PersistenceFailure> {
        self.get_json(
            TABLE_PENDING_PLC_GENESES,
            handle,
            "decode pending plc genesis",
        )
    }

    pub fn put_pending_plc_genesis(
        &self,
        intent: &PendingPlcGenesis,
    ) -> Result<(), PersistenceFailure> {
        let account_exists = self.get_account(&intent.did)?.is_some();
        validate_pending_plc_genesis(&intent.handle, intent, account_exists)?;
        self.put_json(
            TABLE_PENDING_PLC_GENESES,
            &intent.handle,
            intent,
            "encode pending plc genesis",
        )
    }

    pub fn delete_pending_plc_genesis(&self, handle: &str) -> Result<(), PersistenceFailure> {
        self.metadata.delete_kv(TABLE_PENDING_PLC_GENESES, handle)?;
        Ok(())
    }

    pub fn all_pending_plc_geneses(&self) -> Result<Vec<PendingPlcGenesis>, PersistenceFailure> {
        Ok(self
            .list_json_map::<PendingPlcGenesis>(
                TABLE_PENDING_PLC_GENESES,
                "decode pending plc genesis",
            )?
            .into_values()
            .collect())
    }

    pub fn get_pending_plc_update(
        &self,
        did: &str,
    ) -> Result<Option<PendingPlcUpdate>, PersistenceFailure> {
        self.get_json(TABLE_PENDING_PLC_UPDATES, did, "decode pending plc update")
    }

    pub fn put_pending_plc_update(
        &self,
        pending: &PendingPlcUpdate,
    ) -> Result<(), PersistenceFailure> {
        let account_exists = self.get_account(&pending.did)?.is_some();
        validate_pending_plc_update(&pending.did, pending, account_exists)?;
        self.put_json(
            TABLE_PENDING_PLC_UPDATES,
            &pending.did,
            pending,
            "encode pending plc update",
        )
    }

    pub fn delete_pending_plc_update(&self, did: &str) -> Result<(), PersistenceFailure> {
        self.metadata.delete_kv(TABLE_PENDING_PLC_UPDATES, did)?;
        Ok(())
    }

    pub fn all_pending_plc_updates(
        &self,
    ) -> Result<BTreeMap<String, PendingPlcUpdate>, PersistenceFailure> {
        self.list_json_map(TABLE_PENDING_PLC_UPDATES, "decode pending plc update")
    }

    pub fn get_repository_retention(
        &self,
        did: &str,
    ) -> Result<Option<RepositoryRetention>, PersistenceFailure> {
        self.get_json(TABLE_REPO_RETENTION, did, "decode repository retention")
    }

    pub fn put_repository_retention(
        &self,
        did: &str,
        retention: &RepositoryRetention,
    ) -> Result<(), PersistenceFailure> {
        self.put_json(
            TABLE_REPO_RETENTION,
            did,
            retention,
            "encode repository retention",
        )
    }

    pub fn get_repo_journal(&self) -> Result<Option<RepoTransactionJournal>, PersistenceFailure> {
        self.get_json(TABLE_JOURNALS, JOURNAL_KEY_REPO, "decode repo journal")
    }

    pub fn put_repo_journal(
        &self,
        journal: &RepoTransactionJournal,
    ) -> Result<(), PersistenceFailure> {
        self.put_json(
            TABLE_JOURNALS,
            JOURNAL_KEY_REPO,
            journal,
            "encode repo journal",
        )
    }

    pub fn delete_repo_journal(&self) -> Result<(), PersistenceFailure> {
        self.metadata.delete_kv(TABLE_JOURNALS, JOURNAL_KEY_REPO)?;
        Ok(())
    }

    pub fn get_account_journal(
        &self,
    ) -> Result<Option<AccountTransitionJournal>, PersistenceFailure> {
        self.get_json(
            TABLE_JOURNALS,
            JOURNAL_KEY_ACCOUNT,
            "decode account journal",
        )
    }

    pub fn put_account_journal(
        &self,
        journal: &AccountTransitionJournal,
    ) -> Result<(), PersistenceFailure> {
        self.put_json(
            TABLE_JOURNALS,
            JOURNAL_KEY_ACCOUNT,
            journal,
            "encode account journal",
        )
    }

    pub fn delete_account_journal(&self) -> Result<(), PersistenceFailure> {
        self.metadata
            .delete_kv(TABLE_JOURNALS, JOURNAL_KEY_ACCOUNT)?;
        Ok(())
    }

    pub fn get_account_transition_receipt(
        &self,
        id: &str,
    ) -> Result<Option<crate::account::AccountTransitionReceipt>, PersistenceFailure> {
        self.get_json(
            TABLE_ACCOUNT_TRANSITION_RECEIPTS,
            id,
            "decode account transition receipt",
        )
    }

    pub fn all_account_transition_receipts(
        &self,
    ) -> Result<BTreeMap<String, crate::account::AccountTransitionReceipt>, PersistenceFailure>
    {
        self.list_json_map(
            TABLE_ACCOUNT_TRANSITION_RECEIPTS,
            "decode account transition receipt",
        )
    }

    pub fn get_account_deletion_token(
        &self,
        did: &str,
    ) -> Result<Option<crate::account::EmailTokenRecord>, PersistenceFailure> {
        self.get_json(
            TABLE_ACCOUNT_DELETION_TOKENS,
            did,
            "decode account deletion token",
        )
    }

    pub fn put_account_deletion_token(
        &self,
        did: &str,
        token: &crate::account::EmailTokenRecord,
    ) -> Result<(), PersistenceFailure> {
        token.validate().map_err(|err| {
            PersistenceFailure::decode("validate deletion token", did, err.to_string())
        })?;
        self.put_json(
            TABLE_ACCOUNT_DELETION_TOKENS,
            did,
            token,
            "encode account deletion token",
        )
    }

    pub fn delete_account_deletion_token(&self, did: &str) -> Result<(), PersistenceFailure> {
        self.metadata
            .delete_kv(TABLE_ACCOUNT_DELETION_TOKENS, did)?;
        Ok(())
    }

    pub fn get_plc_operation_token(
        &self,
        did: &str,
    ) -> Result<Option<crate::account::EmailTokenRecord>, PersistenceFailure> {
        self.get_json(
            TABLE_PLC_OPERATION_TOKENS,
            did,
            "decode plc operation token",
        )
    }

    pub fn put_plc_operation_token(
        &self,
        did: &str,
        token: &crate::account::EmailTokenRecord,
    ) -> Result<(), PersistenceFailure> {
        token.validate().map_err(|err| {
            PersistenceFailure::decode("validate plc token", did, err.to_string())
        })?;
        self.put_json(
            TABLE_PLC_OPERATION_TOKENS,
            did,
            token,
            "encode plc operation token",
        )
    }

    pub fn get_activation_event_receipt(
        &self,
        id: &str,
    ) -> Result<Option<ActivationEventReceipt>, PersistenceFailure> {
        self.get_json(
            TABLE_ACTIVATION_EVENT_RECEIPTS,
            id,
            "decode activation event receipt",
        )
    }

    pub fn all_activation_event_receipts(
        &self,
    ) -> Result<BTreeMap<String, ActivationEventReceipt>, PersistenceFailure> {
        self.list_json_map(
            TABLE_ACTIVATION_EVENT_RECEIPTS,
            "decode activation event receipt",
        )
    }

    pub fn get_hosting_action_receipt(
        &self,
        id: &str,
    ) -> Result<Option<crate::hosting::HostingActionReceipt>, PersistenceFailure> {
        self.get_json(
            TABLE_HOSTING_ACTION_RECEIPTS,
            id,
            "decode hosting action receipt",
        )
    }

    pub fn put_hosting_action_receipt(
        &self,
        id: &str,
        receipt: &crate::hosting::HostingActionReceipt,
    ) -> Result<(), PersistenceFailure> {
        receipt.validate().map_err(|_| {
            PersistenceFailure::decode(
                "validate hosting action receipt",
                id,
                "hosting action receipt is invalid",
            )
        })?;
        if receipt.action_identity() != id {
            return Err(PersistenceFailure::decode(
                "validate hosting action receipt",
                id,
                "hosting action receipt key differs from its Identity",
            ));
        }
        self.put_json(
            TABLE_HOSTING_ACTION_RECEIPTS,
            id,
            receipt,
            "encode hosting action receipt",
        )
    }

    pub fn append_event(&self, event: &DurableEvent) -> Result<(), PersistenceFailure> {
        event.validate()?;
        let identity = event
            .identity()
            .map_err(PersistenceFailure::EventIdentity)?;
        let bytes = serde_json::to_vec(event).map_err(|err| {
            PersistenceFailure::decode_with_source("encode event", &identity, err)
        })?;
        self.events
            .append_event(event.cursor(), &identity, &bytes)?;
        self.metadata
            .put_event_identity_index(&identity, event.cursor())?;
        Ok(())
    }

    pub fn find_event(&self, identity: &str) -> Result<Option<DurableEvent>, PersistenceFailure> {
        let Some(seq) = self.metadata.lookup_event_seq_by_identity(identity)? else {
            return Ok(None);
        };
        let Some(bytes) = self.events.get_event_by_seq(seq)? else {
            return Ok(None);
        };
        let event: DurableEvent = serde_json::from_slice(&bytes)
            .map_err(|err| PersistenceFailure::decode_with_source("decode event", identity, err))?;
        Ok(Some(event))
    }

    pub fn get_event_by_seq(&self, seq: u64) -> Result<Option<DurableEvent>, PersistenceFailure> {
        let Some(bytes) = self.events.get_event_by_seq(seq)? else {
            return Ok(None);
        };
        let event: DurableEvent = serde_json::from_slice(&bytes).map_err(|err| {
            PersistenceFailure::decode_with_source("decode event", seq.to_string(), err)
        })?;
        Ok(Some(event))
    }

    pub fn list_events_since(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<DurableEvent>, PersistenceFailure> {
        let raw = self.events.list_events_since(after_seq, limit)?;
        raw.into_iter()
            .map(|bytes| {
                serde_json::from_slice(&bytes).map_err(|err| {
                    PersistenceFailure::decode_with_source(
                        "decode event",
                        after_seq.to_string(),
                        err,
                    )
                })
            })
            .collect()
    }

    pub fn all_events(&self) -> Result<Vec<DurableEvent>, PersistenceFailure> {
        let raw = self.events.all_events()?;
        raw.into_iter()
            .map(|bytes| {
                serde_json::from_slice(&bytes)
                    .map_err(|err| PersistenceFailure::decode_with_source("decode event", "*", err))
            })
            .collect()
    }

    pub fn last_event_seq(&self) -> Result<u64, PersistenceFailure> {
        Ok(self.events.last_seq()?)
    }

    pub fn write_block(&self, cid: &str, block: &StoredBlock) -> Result<(), PersistenceFailure> {
        validate_block(cid, block)?;
        let parsed = Cid::new(cid)
            .map_err(|err| PersistenceFailure::decode_with_source("parse block cid", cid, err))?;
        let mut store = self.blocks.clone();
        store
            .write_block(parsed, block.bytes.clone())
            .map_err(|err| PersistenceFailure::io_with_source("write block", cid, err))
    }

    pub fn read_block(&self, cid: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        let parsed = Cid::new(cid)
            .map_err(|err| PersistenceFailure::decode_with_source("parse block cid", cid, err))?;
        self.blocks
            .read_block(&parsed)
            .map_err(|err| PersistenceFailure::io_with_source("read block", cid, err))
    }

    pub fn recover(&mut self) -> Result<(), PersistenceFailure> {
        if let Some(journal) = self.get_repo_journal()? {
            journal.validate_with_stores(&self.blocks, self.blobs.as_ref())?;
            validate_head_local(&journal.did, &journal.new_head, &self.blocks)?;
            verify_durable_repository_event(&journal.event, &self.blocks)?;
            let current_head = self.get_repo_head(&journal.did)?;
            let old_matches = current_head.as_ref() == journal.old_head.as_ref();
            let new_matches = current_head.as_ref() == Some(&journal.new_head);
            let event_identity = journal
                .event
                .identity()
                .map_err(PersistenceFailure::EventIdentity)?;
            let event_present = self.find_event(&event_identity)?.is_some();
            let stage_matches = match journal.stage {
                JournalStage::Prepared => old_matches && !event_present,
                JournalStage::Published => new_matches,
                JournalStage::EventAppended => new_matches && event_present,
            };
            if !stage_matches {
                return Err(PersistenceFailure::InconsistentJournal(
                    "journal stage differs from published head or event".to_owned(),
                ));
            }
            if !event_present {
                self.append_event(&journal.event)?;
            }
            let mut retention = self
                .get_repository_retention(&journal.did)?
                .ok_or_else(|| {
                    PersistenceFailure::InconsistentJournal(
                        "prepared transaction retention is absent".to_owned(),
                    )
                })?;
            let mut completion_journal = journal.clone();
            completion_journal.stage = JournalStage::EventAppended;
            if !retention
                .complete_repository_transaction(&completion_journal)
                .map_err(PersistenceFailure::EventIdentity)?
            {
                return Err(PersistenceFailure::InconsistentJournal(
                    "repository recovery completion observation is inconsistent".to_owned(),
                ));
            }
            let mut ops = Vec::new();
            for (recipient_did, values) in &journal.notifications {
                let mut existing = self.get_notifications(recipient_did)?;
                for item in values {
                    if !existing.iter().any(|e| e.identity() == item.identity()) {
                        existing.push(item.clone());
                    }
                }
                let encoded = serde_json::to_vec(&existing).map_err(|err| {
                    PersistenceFailure::decode_with_source(
                        "encode notifications",
                        recipient_did,
                        err,
                    )
                })?;
                ops.push(MetadataBatchOp::Put {
                    table: TABLE_NOTIFICATIONS,
                    key: recipient_did.clone(),
                    value: encoded,
                });
            }
            let head_bytes = serde_json::to_vec(&journal.new_head).map_err(|err| {
                PersistenceFailure::decode_with_source("encode repo head", &journal.did, err)
            })?;
            ops.push(MetadataBatchOp::Put {
                table: TABLE_REPO_HEADS,
                key: journal.did.clone(),
                value: head_bytes,
            });
            let retention_bytes = serde_json::to_vec(&retention).map_err(|err| {
                PersistenceFailure::decode_with_source(
                    "encode repository retention",
                    &journal.did,
                    err,
                )
            })?;
            ops.push(MetadataBatchOp::Put {
                table: TABLE_REPO_RETENTION,
                key: journal.did.clone(),
                value: retention_bytes,
            });
            ops.push(MetadataBatchOp::Delete {
                table: TABLE_JOURNALS,
                key: JOURNAL_KEY_REPO.to_owned(),
            });
            self.metadata.apply_batch(&ops)?;
        }
        if let Some(journal) = self.get_account_journal()? {
            journal.validate()?;
            let account_published =
                self.get_account(journal.did())?.as_deref() == Some(journal.account_bytes());
            let mut event_published = true;
            for journal_event in journal.events() {
                let id = journal_event
                    .identity()
                    .map_err(PersistenceFailure::EventIdentity)?;
                if self.find_event(&id)?.is_none() {
                    event_published = false;
                    break;
                }
            }
            let valid_stage = match journal.stage() {
                AccountJournalStage::Prepared => !account_published && !event_published,
                AccountJournalStage::Published => account_published,
            };
            if !valid_stage {
                return Err(PersistenceFailure::InconsistentJournal(
                    "account journal stage differs from account or event".to_owned(),
                ));
            }
            for event in journal.events() {
                let id = event
                    .identity()
                    .map_err(PersistenceFailure::EventIdentity)?;
                if self.find_event(&id)?.is_none() {
                    self.append_event(event)?;
                }
            }
            let handle = extract_account_handle(journal.account_bytes())?;
            let old_handle = self
                .get_account(journal.did())?
                .and_then(|bytes| extract_account_handle(&bytes).ok());
            let mut ops = Vec::new();
            if let Some(old_handle) = old_handle {
                if old_handle != handle {
                    ops.push(MetadataBatchOp::DeleteHandleIndex {
                        handle: old_handle,
                        did: journal.did().to_owned(),
                    });
                }
            }
            ops.extend([
                MetadataBatchOp::Put {
                    table: TABLE_ACCOUNTS,
                    key: journal.did().to_owned(),
                    value: journal.account_bytes().to_vec(),
                },
                MetadataBatchOp::PutHandleIndex {
                    handle,
                    did: journal.did().to_owned(),
                },
                MetadataBatchOp::Put {
                    table: TABLE_DID_DOC_RECEIPTS,
                    key: journal.did().to_owned(),
                    value: journal.authority_receipt().to_vec(),
                },
                MetadataBatchOp::Put {
                    table: TABLE_ACCOUNT_TRANSITION_RECEIPTS,
                    key: journal.receipt().request_identity().to_owned(),
                    value: serde_json::to_vec(journal.receipt()).map_err(|err| {
                        PersistenceFailure::decode_with_source(
                            "encode account transition receipt",
                            journal.did(),
                            err,
                        )
                    })?,
                },
                MetadataBatchOp::Delete {
                    table: TABLE_JOURNALS,
                    key: JOURNAL_KEY_ACCOUNT.to_owned(),
                },
            ]);
            for (session_key, _) in journal.revoked_sessions() {
                ops.push(MetadataBatchOp::Delete {
                    table: TABLE_SESSIONS,
                    key: session_key.to_owned(),
                });
                ops.push(MetadataBatchOp::DeleteSessionIndex {
                    did: journal.did().to_owned(),
                    token_hash: session_key.to_owned(),
                });
            }
            for token_key in journal.revoked_oauth_tokens() {
                ops.push(MetadataBatchOp::Delete {
                    table: TABLE_OAUTH_TOKENS,
                    key: token_key.clone(),
                });
            }
            for code_key in journal.revoked_oauth_auth_codes() {
                ops.push(MetadataBatchOp::Delete {
                    table: TABLE_OAUTH_AUTH_CODES,
                    key: code_key.clone(),
                });
            }
            if journal.deletion_token_identity().is_some() {
                ops.push(MetadataBatchOp::Delete {
                    table: TABLE_ACCOUNT_DELETION_TOKENS,
                    key: journal.did().to_owned(),
                });
            }
            if let Some(receipt) = journal.activation_receipt() {
                ops.push(MetadataBatchOp::Put {
                    table: TABLE_ACTIVATION_EVENT_RECEIPTS,
                    key: receipt.transition_request_identity().to_owned(),
                    value: serde_json::to_vec(receipt).map_err(|err| {
                        PersistenceFailure::decode_with_source(
                            "encode activation event receipt",
                            receipt.transition_request_identity(),
                            err,
                        )
                    })?,
                });
            }
            self.metadata.apply_batch(&ops)?;
        }
        Ok(())
    }

    fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        table: &'static str,
        key: &str,
        op: &'static str,
    ) -> Result<Option<T>, PersistenceFailure> {
        let Some(bytes) = self.metadata.get_kv(table, key)? else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|err| PersistenceFailure::decode_with_source(op, key, err))
    }

    fn put_json<T: Serialize>(
        &self,
        table: &'static str,
        key: &str,
        value: &T,
        op: &'static str,
    ) -> Result<(), PersistenceFailure> {
        let bytes = serde_json::to_vec(value)
            .map_err(|err| PersistenceFailure::decode_with_source(op, key, err))?;
        self.metadata.put_kv(table, key, &bytes)?;
        Ok(())
    }

    fn list_json_map<T: for<'de> Deserialize<'de>>(
        &self,
        table: &'static str,
        op: &'static str,
    ) -> Result<BTreeMap<String, T>, PersistenceFailure> {
        let mut out = BTreeMap::new();
        for (key, bytes) in self.metadata.list_kv(table)? {
            let value = serde_json::from_slice(&bytes)
                .map_err(|err| PersistenceFailure::decode_with_source(op, &key, err))?;
            out.insert(key, value);
        }
        Ok(out)
    }
}

fn new_event_generation_identity(directory: &Path) -> Result<String, PersistenceFailure> {
    static GENERATION_COUNTER: AtomicU64 = AtomicU64::new(1);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let counter = GENERATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let source = format!(
        "persistent-store-generation-v1\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        directory.display(),
        std::process::id(),
        now,
        counter
    );
    sha256_hex(source.as_bytes()).map_err(PersistenceFailure::Hash)
}

fn extract_session_did(bytes: &[u8]) -> Option<String> {
    crate::contracts::parse_exact_json_bytes(bytes)
        .ok()
        .and_then(|value| {
            value
                .get("did")
                .and_then(necoherence::exact_json::JsonValue::as_str)
                .map(str::to_owned)
        })
}

pub(crate) fn extract_account_handle(bytes: &[u8]) -> Result<String, PersistenceFailure> {
    let value = crate::contracts::parse_exact_json_bytes(bytes).map_err(|err| {
        PersistenceFailure::decode("decode account handle", "account", format!("{err:?}"))
    })?;
    value
        .get("handle")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .map(str::to_owned)
        .ok_or_else(|| {
            PersistenceFailure::decode(
                "decode account handle",
                "account",
                "account handle is absent",
            )
        })
}

pub(crate) fn validate_block(cid: &str, block: &StoredBlock) -> Result<(), PersistenceFailure> {
    if block.bytes.len() > MAX_BLOCK_BYTES {
        return Err(PersistenceFailure::LimitExceeded("repository block"));
    }
    let codec = match block.codec {
        StoredBlockCodec::DagCbor => neco_cid::Codec::DagCbor,
        StoredBlockCodec::Raw => neco_cid::Codec::Raw,
    };
    let computed = cid_multibase(codec, &block.bytes).map_err(PersistenceFailure::Hash)?;
    if computed != cid {
        return Err(PersistenceFailure::cid_mismatch(
            "validate block",
            cid,
            format!("computed CID {computed} differs from expected {cid}"),
        ));
    }
    Ok(())
}

pub(crate) fn validate_raw(cid: &str, bytes: &[u8]) -> Result<(), PersistenceFailure> {
    validate_block(
        cid,
        &StoredBlock {
            codec: StoredBlockCodec::Raw,
            bytes: bytes.to_vec(),
        },
    )
}

pub(crate) fn validate_account(did: &str, bytes: &[u8]) -> Result<(), PersistenceFailure> {
    let value = crate::contracts::parse_exact_json_bytes(bytes).map_err(|error| {
        PersistenceFailure::decode("validate account", did, format!("account: {error:?}"))
    })?;
    let stored_did = value
        .get("did")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .ok_or_else(|| {
            PersistenceFailure::decode("validate account", did, "account DID is absent")
        })?;
    if stored_did != did || neco_atproto_core::Did::new(stored_did).is_err() {
        return Err(PersistenceFailure::decode(
            "validate account",
            did,
            "account DID is inconsistent",
        ));
    }
    let handle = value
        .get("handle")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .ok_or_else(|| {
            PersistenceFailure::decode("validate account", did, "account handle is absent")
        })?;
    if neco_atproto_core::Handle::new(handle).is_err() {
        return Err(PersistenceFailure::decode(
            "validate account",
            did,
            "account handle is invalid",
        ));
    }
    if value
        .get("passwordHash")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .is_none()
    {
        return Err(PersistenceFailure::decode(
            "validate account",
            did,
            "account password hash is absent",
        ));
    }
    let serde_value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| PersistenceFailure::decode_with_source("validate account", did, error))?;
    let availability: crate::account::AccountAvailability =
        serde_json::from_value(serde_value.get("availability").cloned().ok_or_else(|| {
            PersistenceFailure::decode("validate account", did, "account availability is absent")
        })?)
        .map_err(|error| PersistenceFailure::decode_with_source("validate account", did, error))?;
    availability
        .validate()
        .map_err(|error| PersistenceFailure::decode("validate account", did, error.to_string()))?;
    if availability.receipt().did() != did {
        return Err(PersistenceFailure::decode(
            "validate account",
            did,
            "account observation DID is inconsistent",
        ));
    }
    Ok(())
}

pub(crate) fn validate_account_authority_receipt(
    did: &str,
    account_bytes: &[u8],
    receipt_bytes: &[u8],
) -> Result<(), PersistenceFailure> {
    let account = crate::signing::PersistentRepositoryAuthorityPort::decode_account(account_bytes)
        .map_err(|error| {
            PersistenceFailure::decode("validate authority receipt", did, error.to_string())
        })?;
    let receipt: serde_json::Value = serde_json::from_slice(receipt_bytes).map_err(|error| {
        PersistenceFailure::decode_with_source("validate authority receipt", did, error)
    })?;
    let required_text = |name: &str| {
        receipt
            .get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                PersistenceFailure::decode(
                    "validate authority receipt",
                    did,
                    format!("account authority receipt {name} is absent"),
                )
            })
    };
    if required_text("did")? != did
        || required_text("keyIdentity")?.len() != 64
        || neco_atproto_identity::did_key::parse_did_key(required_text("didKey")?).is_err()
        || neco_atproto_core::Cid::new(required_text("documentRevision")?).is_err()
        || neco_atproto_core::Cid::new(required_text("documentCid")?).is_err()
        || receipt
            .get("accountObservationRevision")
            .and_then(serde_json::Value::as_u64)
            != Some(account.availability.receipt().observation_revision())
        || receipt
            .get("lifecycleRevision")
            .and_then(serde_json::Value::as_u64)
            != Some(account.lifecycle_revision)
    {
        return Err(PersistenceFailure::decode(
            "validate authority receipt",
            did,
            "account authority receipt differs from account state",
        ));
    }
    Ok(())
}

pub(crate) fn validate_session(bytes: &[u8]) -> Result<(), PersistenceFailure> {
    let value = crate::contracts::parse_exact_json_bytes(bytes).map_err(|error| {
        PersistenceFailure::decode("validate session", "session", format!("session: {error:?}"))
    })?;
    let did = value
        .get("did")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .ok_or_else(|| {
            PersistenceFailure::decode("validate session", "session", "session DID is absent")
        })?;
    if neco_atproto_core::Did::new(did).is_err() {
        return Err(PersistenceFailure::decode(
            "validate session",
            did,
            "session DID is invalid",
        ));
    }
    if value
        .get("pairedTokenHash")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .is_none()
    {
        return Err(PersistenceFailure::decode(
            "validate session",
            did,
            "paired session hash is absent",
        ));
    }
    Ok(())
}

pub(crate) fn validate_pending_plc_genesis(
    handle: &str,
    intent: &PendingPlcGenesis,
    account_exists: bool,
) -> Result<(), PersistenceFailure> {
    if handle != intent.handle
        || neco_atproto_core::Handle::new(handle).is_err()
        || neco_atproto_core::Did::new(&intent.did).is_err()
        || intent.pds_endpoint.is_empty()
        || neco_atproto_identity::did_key::parse_did_key(&intent.rotation_did_key).is_err()
        || intent.preparation_identity.is_empty()
        || neco_atproto_identity::did_key::parse_did_key(&intent.repository_did_key).is_err()
        || intent.signature.is_empty()
        || account_exists
        || match intent.stage {
            PlcGenesisStage::Prepared | PlcGenesisStage::Submitted | PlcGenesisStage::Observed => {
                intent.bound_key_identity.is_some()
            }
            PlcGenesisStage::KeyBound => {
                intent.bound_key_identity.as_deref()
                    != Some(
                        crate::signing::RepositoryPublicKey::from_did_key_for_state(
                            &intent.repository_did_key,
                        )
                        .map_err(|_| {
                            PersistenceFailure::decode(
                                "validate pending plc genesis",
                                handle,
                                "pending PLC repository key is invalid",
                            )
                        })?
                        .identity()
                        .map_err(PersistenceFailure::Hash)?
                        .as_str(),
                    )
            }
        }
    {
        return Err(PersistenceFailure::decode(
            "validate pending plc genesis",
            handle,
            "pending PLC genesis is invalid",
        ));
    }
    let operation = pending_genesis_operation(intent).map_err(|error| {
        PersistenceFailure::decode(
            "validate pending plc genesis",
            handle,
            format!("pending PLC genesis: {error:?}"),
        )
    })?;
    let state = neco_atproto_identity::plc::VerifiedPlcState::from_genesis(&operation).map_err(
        |error| {
            PersistenceFailure::decode(
                "validate pending plc genesis",
                handle,
                format!("pending PLC state: {error:?}"),
            )
        },
    )?;
    if state.did().as_str() != intent.did {
        return Err(PersistenceFailure::decode(
            "validate pending plc genesis",
            handle,
            "pending PLC genesis DID differs from intent",
        ));
    }
    let document = state.document().map_err(|error| {
        PersistenceFailure::decode(
            "validate pending plc genesis",
            handle,
            format!("pending PLC document: {error:?}"),
        )
    })?;
    let endpoint = document.pds_endpoint().map_err(|error| {
        PersistenceFailure::decode(
            "validate pending plc genesis",
            handle,
            format!("pending PLC endpoint: {error:?}"),
        )
    })?;
    let expected_endpoint =
        crate::signing::normalized_pds_endpoint(state.did(), &intent.pds_endpoint).map_err(
            |error| {
                PersistenceFailure::decode(
                    "validate pending plc genesis",
                    handle,
                    format!("pending PLC endpoint: {error:?}"),
                )
            },
        )?;
    if document.raw()["alsoKnownAs"] != serde_json::json!([format!("at://{handle}")])
        || endpoint != Some(expected_endpoint.as_str())
    {
        return Err(PersistenceFailure::decode(
            "validate pending plc genesis",
            handle,
            "pending PLC genesis document differs from intent",
        ));
    }
    Ok(())
}

pub(crate) fn validate_pending_plc_update(
    did: &str,
    pending: &PendingPlcUpdate,
    account_exists: bool,
) -> Result<(), PersistenceFailure> {
    if did != pending.did
        || neco_atproto_core::Did::new(did).is_err()
        || !account_exists
        || Cid::new(&pending.cid).is_err()
        || Cid::new(&pending.previous_cid).is_err()
        || pending.operation["type"] != "plc_operation"
        || !pending.operation["sig"].is_string()
        || pending.operation["prev"].as_str() != Some(pending.previous_cid.as_str())
    {
        return Err(PersistenceFailure::decode(
            "validate pending plc update",
            did,
            format!("pending PLC update is invalid for {did}"),
        ));
    }
    Ok(())
}

pub(crate) fn verify_durable_repository_event<S: BlockStore>(
    event: &DurableEvent,
    store: &S,
) -> Result<(), PersistenceFailure> {
    let repository_receipt = event.repository_receipt().ok_or_else(|| {
        PersistenceFailure::InconsistentJournal(
            "repository event proof has a different subject kind".to_owned(),
        )
    })?;
    let commit_cid = Cid::new(repository_receipt.subject_identity()).map_err(|_| {
        PersistenceFailure::decode(
            "verify repository event",
            repository_receipt.subject_identity(),
            "repository event receipt commit CID is invalid",
        )
    })?;
    let commit_bytes = store
        .read_block(&commit_cid)
        .map_err(|error| {
            PersistenceFailure::io_with_source("read event commit", commit_cid.as_str(), error)
        })?
        .ok_or_else(|| {
            PersistenceFailure::decode(
                "verify repository event",
                commit_cid.as_str(),
                "repository event receipt commit is absent",
            )
        })?;
    let commit = CommitData::decode(&commit_bytes).map_err(|error| {
        PersistenceFailure::decode(
            "decode event commit",
            commit_cid.as_str(),
            format!("repository event commit decode failed: {error}"),
        )
    })?;
    let (receipt, witness) = neco_atproto_sync::verify_repository_event_local(
        store,
        event.event_identity(),
        &commit_cid,
        commit.prev(),
        event.payload(),
    )
    .map_err(|error| {
        PersistenceFailure::decode(
            "verify repository event",
            commit_cid.as_str(),
            format!("repository event verification failed: {error}"),
        )
    })?;
    if &receipt != repository_receipt || &witness != event.event_witness() {
        return Err(PersistenceFailure::decode(
            "verify repository event",
            commit_cid.as_str(),
            "repository event receipt or Witness differs from verification result",
        ));
    }
    let expected_ops = crate::repo_ops::derive_repository_ops(store, commit.prev(), &commit)
        .map_err(|err| {
            PersistenceFailure::decode("derive repository ops", commit_cid.as_str(), err)
        })?;
    if event.repository_ops()? != expected_ops {
        return Err(PersistenceFailure::decode(
            "verify repository event ops",
            commit_cid.as_str(),
            "repository event operations differ from the commit graph",
        ));
    }
    Ok(())
}

pub(crate) fn validate_head_local(
    did: &str,
    head: &RepoHead,
    store: &dyn BlockStore,
) -> Result<(), PersistenceFailure> {
    if head.did != did {
        return Err(PersistenceFailure::InconsistentHead(
            "head DID differs from key".to_owned(),
        ));
    }
    let commit_cid = Cid::new(&head.commit_cid)
        .map_err(|_| PersistenceFailure::InconsistentHead("commit CID is invalid".to_owned()))?;
    let commit_bytes = store
        .read_block(&commit_cid)
        .map_err(|error| PersistenceFailure::InconsistentHead(error.to_string()))?
        .ok_or_else(|| PersistenceFailure::InconsistentHead("commit block is absent".to_owned()))?;
    let computed_cid =
        cid_multibase(neco_cid::Codec::DagCbor, &commit_bytes).map_err(PersistenceFailure::Hash)?;
    if computed_cid != head.commit_cid {
        return Err(PersistenceFailure::InconsistentHead(
            "commit block bytes do not match commit CID".to_owned(),
        ));
    }
    let commit = CommitData::decode(&commit_bytes).map_err(|error| {
        PersistenceFailure::InconsistentHead(format!("commit decode failed: {error}"))
    })?;
    if commit.did().as_str() != did || commit.rev().as_str() != head.revision {
        return Err(PersistenceFailure::InconsistentHead(
            "commit DID or revision differs from head".to_owned(),
        ));
    }
    let root_bytes = store
        .read_block(commit.data())
        .map_err(|error| PersistenceFailure::InconsistentHead(error.to_string()))?
        .ok_or_else(|| {
            PersistenceFailure::InconsistentHead("MST root block is absent".to_owned())
        })?;
    neco_atproto_repo::mst::MstNodeDecoder::decode_node(&DagCborMstDecoder, &root_bytes).map_err(
        |error| PersistenceFailure::InconsistentHead(format!("MST root decode failed: {error}")),
    )?;
    Ok(())
}

pub(crate) fn count_reachable_blocks(
    store: &dyn BlockStore,
    commit_cid: &Cid,
    mst_root: &Cid,
) -> Result<usize, PersistenceFailure> {
    let mut reachable = BTreeSet::new();
    let mut paths = BTreeMap::new();
    reachable.insert(commit_cid.as_str().to_owned());
    collect_mst_closure(store, mst_root, &mut reachable, &mut paths)?;
    Ok(reachable.len())
}

pub(crate) fn validate_head(
    did: &str,
    head: &RepoHead,
    store: &dyn BlockStore,
) -> Result<(), PersistenceFailure> {
    if head.did != did {
        return Err(PersistenceFailure::InconsistentHead(
            "head DID differs from key".to_owned(),
        ));
    }
    let commit_cid = Cid::new(&head.commit_cid)
        .map_err(|_| PersistenceFailure::InconsistentHead("commit CID is invalid".to_owned()))?;
    let commit_bytes = store
        .read_block(&commit_cid)
        .map_err(|error| PersistenceFailure::InconsistentHead(error.to_string()))?
        .ok_or_else(|| PersistenceFailure::InconsistentHead("commit block is absent".to_owned()))?;
    let commit = CommitData::decode(&commit_bytes).map_err(|error| {
        PersistenceFailure::InconsistentHead(format!("commit decode failed: {error}"))
    })?;
    if commit.did().as_str() != did || commit.rev().as_str() != head.revision {
        return Err(PersistenceFailure::InconsistentHead(
            "commit DID or revision differs from head".to_owned(),
        ));
    }
    neco_atproto_repo::verify_mst_integrity(
        &RefBlockStore(store),
        &DagCborMstDecoder,
        commit.data(),
    )
    .map_err(|error| {
        PersistenceFailure::InconsistentHead(format!("MST verification failed: {error}"))
    })?;
    let mut reachable = BTreeSet::new();
    let mut paths = BTreeMap::new();
    reachable.insert(head.commit_cid.clone());
    collect_mst_closure(store, commit.data(), &mut reachable, &mut paths)?;
    let declared = head
        .reachable_blocks
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    if declared.len() != head.reachable_blocks.len() || declared != reachable {
        return Err(PersistenceFailure::InconsistentHead(
            "reachable block declaration differs from repository closure".to_owned(),
        ));
    }
    Ok(())
}

pub fn materialize_repository_head(
    store: &dyn BlockStore,
    commit_cid: &Cid,
) -> Result<(RepoHead, BTreeMap<String, StoredBlock>), PersistenceFailure> {
    let commit_bytes = store
        .read_block(commit_cid)
        .map_err(|error| PersistenceFailure::InconsistentHead(error.to_string()))?
        .ok_or_else(|| PersistenceFailure::InconsistentHead("commit block is absent".to_owned()))?;
    let commit = CommitData::decode(&commit_bytes).map_err(|error| {
        PersistenceFailure::InconsistentHead(format!("commit decode failed: {error}"))
    })?;
    let mut blocks = BTreeMap::new();
    blocks.insert(
        commit_cid.as_str().to_owned(),
        StoredBlock {
            codec: StoredBlockCodec::DagCbor,
            bytes: commit_bytes,
        },
    );
    let mut paths = BTreeMap::new();
    collect_repository_blocks(store, commit.data(), &mut blocks, &mut paths)?;
    let head = RepoHead {
        did: commit.did().as_str().to_owned(),
        revision: commit.rev().as_str().to_owned(),
        commit_cid: commit_cid.as_str().to_owned(),
        reachable_blocks: blocks.keys().cloned().collect(),
    };
    let view = MapBlockView { blocks: &blocks };
    validate_head(&head.did, &head, &view)?;
    Ok((head, blocks))
}

struct RefBlockStore<'a>(&'a dyn BlockStore);

impl BlockStore for RefBlockStore<'_> {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        self.0.read_block(cid)
    }

    fn write_block(&mut self, _cid: Cid, _data: Vec<u8>) -> Result<(), BlockStoreError> {
        Err(BlockStoreError::Io("block view is read-only".to_owned()))
    }
}

struct MapBlockView<'a> {
    blocks: &'a BTreeMap<String, StoredBlock>,
}

impl BlockStore for MapBlockView<'_> {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        Ok(self
            .blocks
            .get(cid.as_str())
            .map(|block| block.bytes.clone()))
    }

    fn write_block(&mut self, _cid: Cid, _data: Vec<u8>) -> Result<(), BlockStoreError> {
        Err(BlockStoreError::Io("block view is read-only".to_owned()))
    }
}

fn collect_repository_blocks(
    store: &dyn BlockStore,
    cid: &Cid,
    blocks: &mut BTreeMap<String, StoredBlock>,
    paths: &mut BTreeMap<String, String>,
) -> Result<(), PersistenceFailure> {
    if blocks.contains_key(cid.as_str()) {
        return Err(PersistenceFailure::InconsistentHead(
            "repository closure contains a cycle".to_owned(),
        ));
    }
    let bytes = store
        .read_block(cid)
        .map_err(|error| PersistenceFailure::InconsistentHead(error.to_string()))?
        .ok_or_else(|| {
            PersistenceFailure::InconsistentHead(format!("MST block is absent: {}", cid.as_str()))
        })?;
    let node = DagCborMstDecoder.decode_node(&bytes).map_err(|error| {
        PersistenceFailure::InconsistentHead(format!("MST decode failed: {error}"))
    })?;
    blocks.insert(
        cid.as_str().to_owned(),
        StoredBlock {
            codec: StoredBlockCodec::DagCbor,
            bytes,
        },
    );
    if let Some(left) = node.left() {
        collect_repository_blocks(store, left, blocks, paths)?;
    }
    for entry in node.entries() {
        if paths
            .insert(entry.key().to_owned(), entry.value().as_str().to_owned())
            .is_some()
        {
            return Err(PersistenceFailure::InconsistentHead(format!(
                "repository path appears more than once: {}",
                entry.key()
            )));
        }
        let record_bytes = store
            .read_block(entry.value())
            .map_err(|error| PersistenceFailure::InconsistentHead(error.to_string()))?
            .ok_or_else(|| {
                PersistenceFailure::InconsistentHead(format!(
                    "record block is absent: {}",
                    entry.value().as_str()
                ))
            })?;
        let decoded = neco_cbor::decode_dag(&record_bytes).map_err(|error| {
            PersistenceFailure::InconsistentHead(format!("record decode failed: {error}"))
        })?;
        if !matches!(decoded, neco_cbor::CborValue::Map(_)) {
            return Err(PersistenceFailure::InconsistentHead(
                "record block is not a DRISL map".to_owned(),
            ));
        }
        if let Some(existing) = blocks.get(entry.value().as_str()) {
            if existing.bytes != record_bytes {
                return Err(PersistenceFailure::InconsistentHead(
                    "same record CID resolved to different bytes".to_owned(),
                ));
            }
        } else {
            blocks.insert(
                entry.value().as_str().to_owned(),
                StoredBlock {
                    codec: StoredBlockCodec::DagCbor,
                    bytes: record_bytes,
                },
            );
        }
        if let Some(tree) = entry.tree() {
            collect_repository_blocks(store, tree, blocks, paths)?;
        }
    }
    Ok(())
}

fn collect_mst_closure(
    store: &dyn BlockStore,
    cid: &Cid,
    reachable: &mut BTreeSet<String>,
    paths: &mut BTreeMap<String, String>,
) -> Result<(), PersistenceFailure> {
    if !reachable.insert(cid.as_str().to_owned()) {
        return Err(PersistenceFailure::InconsistentHead(
            "repository closure contains a cycle".to_owned(),
        ));
    }
    let bytes = store
        .read_block(cid)
        .map_err(|error| PersistenceFailure::InconsistentHead(error.to_string()))?
        .ok_or_else(|| {
            PersistenceFailure::InconsistentHead(format!("MST block is absent: {}", cid.as_str()))
        })?;
    let node = DagCborMstDecoder.decode_node(&bytes).map_err(|error| {
        PersistenceFailure::InconsistentHead(format!("MST decode failed: {error}"))
    })?;
    if let Some(left) = node.left() {
        collect_mst_closure(store, left, reachable, paths)?;
    }
    for entry in node.entries() {
        if paths
            .insert(entry.key().to_owned(), entry.value().as_str().to_owned())
            .is_some()
        {
            return Err(PersistenceFailure::InconsistentHead(format!(
                "repository path appears more than once: {}",
                entry.key()
            )));
        }
        let record = store
            .read_block(entry.value())
            .map_err(|error| PersistenceFailure::InconsistentHead(error.to_string()))?
            .ok_or_else(|| {
                PersistenceFailure::InconsistentHead(format!(
                    "record block is absent: {}",
                    entry.value().as_str()
                ))
            })?;
        let decoded = neco_cbor::decode_dag(&record).map_err(|error| {
            PersistenceFailure::InconsistentHead(format!("record decode failed: {error}"))
        })?;
        if !matches!(decoded, neco_cbor::CborValue::Map(_)) {
            return Err(PersistenceFailure::InconsistentHead(
                "record block is not a DRISL map".to_owned(),
            ));
        }
        reachable.insert(entry.value().as_str().to_owned());
        if let Some(tree) = entry.tree() {
            collect_mst_closure(store, tree, reachable, paths)?;
        }
    }
    Ok(())
}

fn reject_symlink(path: &Path) -> Result<(), PersistenceFailure> {
    let metadata = fs::symlink_metadata(path).map_err(|err| {
        PersistenceFailure::io_with_source(
            "stat storage directory",
            path.display().to_string(),
            err,
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(PersistenceFailure::io(
            "open storage directory",
            path.display().to_string(),
            "storage directory must not be a symbolic link",
        ));
    }
    Ok(())
}
