#![cfg_attr(not(any(test, feature = "test-fixtures")), allow(dead_code))]

use neco_atproto_server_core::json::JsonValueExt;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::blob_store::FsBlobStore;
use crate::content_hash::{cid_multibase, sha256_hex, ContentHashFailure};
use crate::redb_store::RedbMetadataStore;
use crate::retention::RepositoryRetention;
use crate::storage_ports::{
    BlobRead, BlobWrite, MemoryBlobStore, MemoryMetadataStore, MetadataTableStats, PdsMetadataRead,
    PdsMetadataWrite, StorageError, StorageErrorKind, StorageReadMetrics,
    PDS_STORAGE_SCHEMA_VERSION, TABLE_ACCOUNTS, TABLE_ACCOUNT_DELETION_TOKENS,
    TABLE_ACCOUNT_PREFERENCES, TABLE_ACCOUNT_TRANSITION_RECEIPTS, TABLE_ACTIVATION_EVENT_RECEIPTS,
    TABLE_DID_DOC_RECEIPTS, TABLE_HOSTING_ACTION_RECEIPTS, TABLE_INACTIVE_IMPORT_CANDIDATES,
    TABLE_JOURNALS, TABLE_MISSING_BLOB_SNAPSHOTS, TABLE_NOTIFICATIONS, TABLE_PENDING_PLC_GENESES,
    TABLE_PENDING_PLC_UPDATES, TABLE_PLC_GENESIS_REJECTIONS, TABLE_PLC_OPERATION_TOKENS,
    TABLE_REPO_HEADS, TABLE_REPO_RETENTION, TABLE_SESSIONS, TABLE_SIGNING_KEY_REFS,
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
    InconsistentHead {
        detail: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    InconsistentJournal {
        detail: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    Hash(ContentHashFailure),
    EventIdentity(neco_atproto_sync::PdsEventFailure),
    Storage(StorageError),
}

impl PersistenceFailure {
    pub(crate) fn storage(err: StorageError) -> Self {
        Self::Storage(err)
    }

    pub fn inconsistent_head(detail: impl Into<String>) -> Self {
        Self::InconsistentHead {
            detail: detail.into(),
            source: None,
        }
    }

    pub fn inconsistent_head_with_source(
        detail: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::InconsistentHead {
            detail: detail.into(),
            source: Some(Box::new(source)),
        }
    }

    pub fn inconsistent_journal(detail: impl Into<String>) -> Self {
        Self::InconsistentJournal {
            detail: detail.into(),
            source: None,
        }
    }

    pub fn inconsistent_journal_with_source(
        detail: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::InconsistentJournal {
            detail: detail.into(),
            source: Some(Box::new(source)),
        }
    }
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
            Self::InconsistentHead { .. } => "verify repository head",
            Self::InconsistentJournal { .. } => "verify transaction journal",
            Self::Hash(_) => "compute content hash",
            Self::EventIdentity(_) => "compute event identity",
            Self::Storage(err) => err.operation,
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
            Self::InconsistentHead { .. } => "repo_head",
            Self::InconsistentJournal { .. } => "journal",
            Self::Hash(_) => "content_hash",
            Self::EventIdentity(_) => "event_identity",
            Self::Storage(err) => &err.subject,
        }
    }

    pub fn from_storage(mut err: StorageError) -> Self {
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
            Self::InconsistentHead {
                detail,
                source: Some(source),
            } => {
                write!(
                    formatter,
                    "PDS repository head is inconsistent: {detail}: {source}"
                )
            }
            Self::InconsistentHead {
                detail,
                source: None,
            } => {
                write!(formatter, "PDS repository head is inconsistent: {detail}")
            }
            Self::InconsistentJournal {
                detail,
                source: Some(source),
            } => {
                write!(
                    formatter,
                    "PDS publication journal is inconsistent: {detail}: {source}"
                )
            }
            Self::InconsistentJournal {
                detail,
                source: None,
            } => {
                write!(formatter, "PDS publication journal is inconsistent: {detail}")
            }
            Self::Hash(cause) => write!(formatter, "PDS content hash failed: {cause}"),
            Self::EventIdentity(cause) => write!(formatter, "PDS event Identity failed: {cause}"),
            Self::Storage(cause) => write!(formatter, "{cause}"),
        }
    }
}

impl std::error::Error for PersistenceFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. }
            | Self::Database { source, .. }
            | Self::DecodeFailure { source, .. }
            | Self::CidMismatch { source, .. }
            | Self::InconsistentHead { source, .. }
            | Self::InconsistentJournal { source, .. } => source
                .as_deref()
                .map(|err| err as &(dyn std::error::Error + 'static)),
            Self::Hash(cause) => Some(cause),
            Self::EventIdentity(cause) => Some(cause),
            Self::Storage(cause) => Some(cause),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct BlockReader {
    inner: SharedBlockStore,
}

impl BlockReader {
    pub(crate) fn new(inner: SharedBlockStore) -> Self {
        Self { inner }
    }

    pub fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        self.inner
            .read_block(cid)
            .map_err(|err| PersistenceFailure::io_with_source("read block", cid.as_str(), err))
    }

    pub(crate) fn as_read_only_store(&self) -> impl BlockStore + '_ {
        ReadOnlyBlockStore(&self.inner)
    }
}

struct ReadOnlyBlockStore<'a>(&'a SharedBlockStore);

impl BlockStore for ReadOnlyBlockStore<'_> {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        self.0.read_block(cid)
    }

    fn write_block(&mut self, _cid: Cid, _data: Vec<u8>) -> Result<(), BlockStoreError> {
        Err(BlockStoreError::Io("block view is read-only".to_owned()))
    }
}

#[derive(Clone)]
pub(crate) struct SharedBlockStore {
    inner: Arc<Mutex<Box<dyn BlockStore + Send + Sync>>>,
}

impl SharedBlockStore {
    pub(crate) fn new(store: impl BlockStore + Send + Sync + 'static) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Box::new(store))),
        }
    }

    pub(crate) fn in_memory() -> Self {
        Self::new(MemoryBlockStore::new())
    }

    pub(crate) fn open_file(directory: impl AsRef<Path>) -> Result<Self, PersistenceFailure> {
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
        let guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                drop(poisoned);
                return Err(BlockStoreError::Io(
                    "shared block store mutex poisoned".to_owned(),
                ));
            }
        };
        guard.read_block(cid)
    }

    fn write_block(&mut self, cid: Cid, data: Vec<u8>) -> Result<(), BlockStoreError> {
        let mut guard = match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                drop(poisoned);
                return Err(BlockStoreError::Io(
                    "shared block store mutex poisoned".to_owned(),
                ));
            }
        };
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
        neco_atproto_core::Did::new(&self.recipient_did).map_err(|err| {
            PersistenceFailure::decode_with_source("validate notification", &self.uri, err)
        })?;
        neco_atproto_core::Did::new(&self.actor_did).map_err(|err| {
            PersistenceFailure::decode_with_source("validate notification", &self.uri, err)
        })?;
        neco_atproto_core::AtUri::new(&self.uri).map_err(|err| {
            PersistenceFailure::decode_with_source("validate notification", &self.uri, err)
        })?;
        Cid::new(&self.cid).map_err(|err| {
            PersistenceFailure::decode_with_source("validate notification", &self.uri, err)
        })?;
        if let Some(value) = &self.reason_subject {
            neco_atproto_core::AtUri::new(value).map_err(|err| {
                PersistenceFailure::decode_with_source("validate notification", &self.uri, err)
            })?;
        }
        if self.actor_handle.is_empty()
            || self.reason != "reply"
            || self.indexed_at.is_empty()
            || self.record.is_empty()
        {
            return Err(PersistenceFailure::decode(
                "validate notification",
                &self.uri,
                "stored notification is invalid",
            ));
        }
        crate::contracts::parse_exact_json_bytes(&self.record).map_err(|err| {
            PersistenceFailure::decode_with_source("validate notification", &self.uri, err)
        })?;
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
    ops: Vec<DurableRepoOp>,
    proof: DurableEventProof,
    event_witness: PdsEventWitness,
    coverage: PdsEventCoverage,
    auth_scope: PdsEventAuthScope,
    capability_identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    creation_intent_id: Option<String>,
}

pub(crate) struct LegacyDurableEventFields {
    pub(crate) binding_identity: String,
    pub(crate) identity: PdsEventIdentity,
    pub(crate) generation: PdsSourceGeneration,
    pub(crate) cursor: PdsEventCursor,
    pub(crate) sequenced_at: String,
    pub(crate) kind: String,
    pub(crate) subject_revision: String,
    pub(crate) payload: Vec<u8>,
    pub(crate) ops: Vec<DurableRepoOp>,
    pub(crate) proof: DurableEventProof,
    pub(crate) event_witness: PdsEventWitness,
    pub(crate) coverage: PdsEventCoverage,
    pub(crate) auth_scope: PdsEventAuthScope,
    pub(crate) capability_identity: String,
}

impl DurableEvent {
    pub(crate) fn from_legacy_fields(fields: LegacyDurableEventFields) -> Self {
        Self {
            binding_identity: fields.binding_identity,
            identity: fields.identity,
            generation: fields.generation,
            cursor: fields.cursor,
            sequenced_at: fields.sequenced_at,
            kind: fields.kind,
            subject_revision: fields.subject_revision,
            payload: fields.payload,
            ops: fields.ops,
            proof: fields.proof,
            event_witness: fields.event_witness,
            coverage: fields.coverage,
            auth_scope: fields.auth_scope,
            capability_identity: fields.capability_identity,
            creation_intent_id: None,
        }
    }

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
            creation_intent_id: None,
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
            creation_intent_id: None,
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
            creation_intent_id: None,
        };
        event.binding_identity = event.compute_binding_identity()?;
        event.validate()?;
        Ok(event)
    }

    pub(crate) fn with_creation_intent_id(mut self, intent_id: String) -> Self {
        self.creation_intent_id = Some(intent_id);
        self
    }

    pub(crate) fn creation_intent_id(&self) -> Option<&str> {
        self.creation_intent_id.as_deref()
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

    pub fn coverage(&self) -> &PdsEventCoverage {
        &self.coverage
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
        neco_atproto_core::Datetime::new(&self.sequenced_at).map_err(|err| {
            PersistenceFailure::decode_with_source(
                "validate event",
                self.cursor.sequence().to_string(),
                err,
            )
        })?;
        if self.binding_identity != self.compute_binding_identity()?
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
                PersistenceFailure::decode_with_source(
                    "verify event witness",
                    self.cursor.sequence().to_string(),
                    error,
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
    pub(crate) fn validate_with_readers(
        &self,
        blocks: &dyn BlockStore,
        blobs: &dyn BlobRead,
    ) -> Result<(), PersistenceFailure> {
        self.validate_with_has_blob(blocks, |cid| blobs.has_blob(cid))
    }

    fn validate_with_has_blob(
        &self,
        blocks: &dyn BlockStore,
        mut has_blob: impl FnMut(&str) -> Result<bool, StorageError>,
    ) -> Result<(), PersistenceFailure> {
        if self.did != self.new_head.did {
            return Err(PersistenceFailure::inconsistent_journal(
                "journal DID differs from new head",
            ));
        }
        for cid_str in &self.block_cids {
            let cid = Cid::new(cid_str).map_err(|err| {
                PersistenceFailure::inconsistent_journal_with_source(
                    format!("journal block CID is invalid: {cid_str}"),
                    err,
                )
            })?;
            let bytes = blocks
                .read_block(&cid)
                .map_err(|err| {
                    PersistenceFailure::io_with_source("read journal block", cid_str, err)
                })?
                .ok_or_else(|| {
                    PersistenceFailure::inconsistent_journal(format!(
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
            if !has_blob(cid_str).map_err(PersistenceFailure::from_storage)? {
                return Err(PersistenceFailure::inconsistent_journal(format!(
                    "journal blob is absent from blob store: {cid_str}"
                )));
            }
        }
        for (recipient_did, notifications) in &self.notifications {
            neco_atproto_core::Did::new(recipient_did).map_err(|err| {
                PersistenceFailure::inconsistent_journal_with_source(
                    "journal notification recipient DID is invalid",
                    err,
                )
            })?;
            for notification in notifications {
                if notification.recipient_did != *recipient_did {
                    return Err(PersistenceFailure::inconsistent_journal(
                        "journal notifications are invalid",
                    ));
                }
                notification.validate().map_err(|err| {
                    PersistenceFailure::inconsistent_journal_with_source(
                        "journal notifications are invalid",
                        err,
                    )
                })?;
            }
        }
        if let Some(old_head) = &self.old_head {
            if old_head.did != self.did {
                return Err(PersistenceFailure::inconsistent_journal(
                    "old head DID differs from journal",
                ));
            }
        }
        let commit_cid = Cid::new(&self.new_head.commit_cid).map_err(|err| {
            PersistenceFailure::inconsistent_journal_with_source("new commit CID is invalid", err)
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
                PersistenceFailure::inconsistent_journal(
                    "new commit block is absent from block store",
                )
            })?;
        let commit = CommitData::decode(&commit_bytes).map_err(|error| {
            PersistenceFailure::inconsistent_journal_with_source("new commit decode failed", error)
        })?;
        let expected_prev = self.old_head.as_ref().map(|head| head.commit_cid.as_str());
        if commit.prev().map(Cid::as_str) != expected_prev {
            return Err(PersistenceFailure::inconsistent_journal(
                "new commit prev differs from old head",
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
        let [identity_event, account_event, commit_event] = events else {
            return Err(PersistenceFailure::inconsistent_journal(
                "activation event sequence differs",
            ));
        };
        if !transition.is_activating()
            || [identity_event, account_event, commit_event]
                .into_iter()
                .map(DurableEvent::kind)
                .ne(["#identity", "#account", "#commit"])
            || events.windows(2).any(|pair| {
                let [first, second] = pair else {
                    return true;
                };
                second.cursor() != first.cursor() + 1
                    || second.generation_identity() != first.generation_identity()
            })
        {
            return Err(PersistenceFailure::inconsistent_journal(
                "activation event sequence differs",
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
                PersistenceFailure::inconsistent_journal("activation authority revision is absent")
            })?;
        let did = transition.availability().receipt().did();
        let commit = commit_event.repository_receipt().ok_or_else(|| {
            PersistenceFailure::inconsistent_journal("activation repository receipt is absent")
        })?;
        transition
            .verify_publication(account_event)
            .map_err(|error| {
                PersistenceFailure::inconsistent_journal_with_source(
                    "activation event verification failed",
                    error,
                )
            })?;
        if identity_event.subject_revision() != authority_revision
            || account_event.subject_revision()
                != transition.result_observation_revision().to_string()
            || transition.publication_authority_receipt() != Some(authority_receipt)
            || match identity_event.proof() {
                DurableEventProof::Identity(receipt) => receipt.did() != did,
                _ => true,
            }
            || match account_event.proof() {
                DurableEventProof::Account(receipt) => receipt.did() != did,
                _ => true,
            }
        {
            return Err(PersistenceFailure::inconsistent_journal(
                "activation authority, account, or DID binding differs",
            ));
        }
        let mut receipt = Self {
            receipt_identity: String::new(),
            transition_request_identity: transition.request_identity().to_owned(),
            did: did.to_owned(),
            generation_identity: identity_event.generation_identity().to_owned(),
            first_cursor: identity_event.cursor(),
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
                JsonValue::Int((self.first_cursor).into()),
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
                JsonValue::Int((self.account_availability_revision).into()),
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
    #[serde(default)]
    revoked_oauth_par_requests: Vec<String>,
    stage: AccountJournalStage,
}

impl AccountTransitionJournal {
    #[cfg(test)]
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
        .map_err(|error| {
            PersistenceFailure::inconsistent_journal_with_source(
                "account event authorization failed",
                error,
            )
        })?
        .identity()
        .map_err(|error| {
            PersistenceFailure::inconsistent_journal_with_source(
                "account event grant identity failed",
                error,
            )
        })?;
        let account_event = events
            .iter()
            .find(|event| event.kind() == "#account")
            .ok_or_else(|| {
                PersistenceFailure::inconsistent_journal("account journal event is absent")
            })?;
        receipt
            .bind_publication(
                account_bytes.clone(),
                authority_receipt.clone(),
                account_event,
                capability_identity,
                revoked_sessions,
            )
            .map_err(|error| {
                PersistenceFailure::inconsistent_journal_with_source(
                    "account transition publication binding failed",
                    error,
                )
            })?;
        let activation_receipt = if receipt.is_activating() {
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
            revoked_oauth_par_requests: Vec::new(),
            stage: AccountJournalStage::Prepared,
        };
        journal.validate()?;
        Ok(journal)
    }

    #[cfg(test)]
    pub(crate) fn with_revoked_oauth(
        mut self,
        revoked_oauth_tokens: Vec<String>,
        revoked_oauth_auth_codes: Vec<String>,
        revoked_oauth_par_requests: Vec<String>,
    ) -> Result<Self, PersistenceFailure> {
        self.revoked_oauth_tokens = revoked_oauth_tokens;
        self.revoked_oauth_auth_codes = revoked_oauth_auth_codes;
        self.revoked_oauth_par_requests = revoked_oauth_par_requests;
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

    pub(crate) fn revoked_oauth_par_requests(&self) -> &[String] {
        &self.revoked_oauth_par_requests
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

    #[cfg(test)]
    pub(crate) fn set_stage(&mut self, stage: AccountJournalStage) {
        self.stage = stage;
    }

    pub fn validate(&self) -> Result<(), PersistenceFailure> {
        self.validate_envelope()?;
        validate_account(&self.did, &self.account_bytes)?;
        validate_account_authority_receipt(
            &self.did,
            &self.account_bytes,
            &self.authority_receipt,
        )?;
        let stored: serde_json::Value =
            serde_json::from_slice(&self.account_bytes).map_err(|error| {
                PersistenceFailure::decode_with_source("decode journal account", &self.did, error)
            })?;
        let stored_declaration: crate::account_lifecycle::AccountDeclaration =
            serde_json::from_value(stored.get("stateDeclaration").cloned().ok_or_else(|| {
                PersistenceFailure::inconsistent_journal(
                    "account journal stateDeclaration is absent",
                )
            })?)
            .map_err(|error| {
                PersistenceFailure::decode_with_source(
                    "decode journal stateDeclaration",
                    &self.did,
                    error,
                )
            })?;
        let derived_availability = crate::account_lifecycle::derive_availability(
            &stored_declaration,
        )
        .map_err(|error| {
            PersistenceFailure::decode_with_source(
                "validate journal stateDeclaration",
                &self.did,
                error,
            )
        })?;
        if Some(&stored_declaration) != self.receipt.declaration()
            || derived_availability != *self.receipt.availability()
        {
            return Err(PersistenceFailure::inconsistent_journal(
                "account transition receipt, state, or event differs",
            ));
        }
        let credentials_revoked = stored_declaration.deleted_at.is_some();
        match self.receipt.action() {
            crate::account_lifecycle::AccountAction::Delete => {
                if !credentials_revoked {
                    return Err(PersistenceFailure::inconsistent_journal(
                        "account deletion does not revoke credentials and sessions",
                    ));
                }
            }
            _ if credentials_revoked => {
                return Err(PersistenceFailure::inconsistent_journal(
                    "non-delete transition revokes credentials or sessions",
                ));
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn validate_envelope(&self) -> Result<(), PersistenceFailure> {
        self.receipt.validate().map_err(|error| {
            PersistenceFailure::inconsistent_journal_with_source(
                "account transition receipt is invalid",
                error,
            )
        })?;
        if self.receipt.request_identity().is_empty() || self.authority_receipt.is_empty() {
            return Err(PersistenceFailure::inconsistent_journal(
                "account request Identity is absent",
            ));
        }
        if self.events.is_empty() {
            return Err(PersistenceFailure::inconsistent_journal(
                "account journal events are absent",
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
                return Err(PersistenceFailure::inconsistent_journal(
                    "account journal event subject differs",
                ));
            }
        }
        let expected_kinds: &[&str] = if self.receipt.is_activating() {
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
                let [first, second] = events else {
                    return true;
                };
                second.cursor() != first.cursor() + 1
                    || second.generation_identity() != first.generation_identity()
            })
        {
            return Err(PersistenceFailure::inconsistent_journal(
                "account journal event sequence differs",
            ));
        }
        match (
            self.receipt.is_activating(),
            self.activation_receipt.as_ref(),
        ) {
            (true, Some(receipt)) => {
                let verified = ActivationEventReceipt::verify(
                    &self.receipt,
                    &self.authority_receipt,
                    &self.events,
                )?;
                if receipt != &verified {
                    return Err(PersistenceFailure::inconsistent_journal(
                        "activation event receipt differs",
                    ));
                }
            }
            (true, None) | (false, Some(_)) => {
                return Err(PersistenceFailure::inconsistent_journal(
                    "activation event receipt presence differs",
                ));
            }
            (false, None) => {}
        }
        let account_event = self
            .events
            .iter()
            .find(|event| event.kind() == "#account")
            .ok_or_else(|| PersistenceFailure::inconsistent_journal("account event is absent"))?;
        self.receipt
            .verify_publication(account_event)
            .map_err(|error| {
                PersistenceFailure::inconsistent_journal_with_source(
                    "account publication verification failed",
                    error,
                )
            })?;
        let did = neco_atproto_core::Did::new(&self.did).map_err(|err| {
            PersistenceFailure::inconsistent_journal_with_source(
                "account journal DID is invalid",
                err,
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
            PersistenceFailure::inconsistent_journal_with_source(
                "account event encoding failed",
                error,
            )
        })?;
        if self.receipt.previous_availability().receipt().did() != self.did
            || self.receipt.availability().receipt().did() != self.did
            || account_event.subject_revision()
                != self.receipt.result_observation_revision().to_string()
            || account_event.payload() != expected_payload
            || account_event.event_identity().provenance().source_cursor() != account_event.cursor()
            || self.receipt.publication_account_bytes() != Some(self.account_bytes.as_slice())
            || self.receipt.publication_authority_receipt()
                != Some(self.authority_receipt.as_slice())
        {
            return Err(PersistenceFailure::inconsistent_journal(
                "account transition receipt, state, or event differs",
            ));
        }
        match self.receipt.action() {
            crate::account_lifecycle::AccountAction::Delete => {
                for (key, bytes) in self.revoked_sessions() {
                    validate_session(bytes)?;
                    let session =
                        crate::contracts::parse_exact_json_bytes(bytes).map_err(|error| {
                            PersistenceFailure::decode_with_source(
                                "decode revoked session",
                                key,
                                error,
                            )
                        })?;
                    if key.is_empty()
                        || session
                            .get("did")
                            .and_then(necoherence::exact_json::JsonValue::as_str)
                            != Some(self.did())
                    {
                        return Err(PersistenceFailure::inconsistent_journal(
                            "account deletion session inventory differs from the account",
                        ));
                    }
                }
            }
            _ if self.revoked_sessions().next().is_some() => {
                return Err(PersistenceFailure::inconsistent_journal(
                    "non-delete transition revokes credentials or sessions",
                ));
            }
            _ => {}
        }
        if self.receipt.is_activating()
            && (!self.revoked_oauth_tokens.is_empty()
                || !self.revoked_oauth_auth_codes.is_empty()
                || !self.revoked_oauth_par_requests.is_empty())
        {
            return Err(PersistenceFailure::inconsistent_journal(
                "activation transition revokes OAuth credentials",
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
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub password_hash: String,
    #[serde(default)]
    pub invite_code: Option<String>,
    #[serde(default)]
    pub intent_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlcGenesisRejection {
    pub did: String,
    pub handle: String,
    pub directory_status: u16,
    pub observed_at: String,
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn compute_plc_genesis_intent_id(
    operation: &neco_atproto_identity::plc::SignedPlcOperation,
) -> Result<String, PersistenceFailure> {
    sha256_hex(operation.canonical_bytes()).map_err(PersistenceFailure::Hash)
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn intent_event_identity_key(intent_id: &str, did: &str, kind: &str) -> String {
    format!("creation-intent:{intent_id}:{did}:{kind}")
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
    let exact = necoherence::exact_json::JsonValue::Obj(vec![
        (
            "type".to_owned(),
            necoherence::exact_json::JsonValue::Str("plc_operation".to_owned()),
        ),
        (
            "rotationKeys".to_owned(),
            necoherence::exact_json::JsonValue::Arr(vec![necoherence::exact_json::JsonValue::Str(
                intent.rotation_did_key.clone(),
            )]),
        ),
        (
            "verificationMethods".to_owned(),
            necoherence::exact_json::JsonValue::Obj(vec![(
                "atproto".to_owned(),
                necoherence::exact_json::JsonValue::Str(intent.repository_did_key.clone()),
            )]),
        ),
        (
            "alsoKnownAs".to_owned(),
            necoherence::exact_json::JsonValue::Arr(vec![necoherence::exact_json::JsonValue::Str(
                format!("at://{}", intent.handle),
            )]),
        ),
        (
            "services".to_owned(),
            necoherence::exact_json::JsonValue::Obj(vec![(
                "atproto_pds".to_owned(),
                necoherence::exact_json::JsonValue::Obj(vec![
                    (
                        "type".to_owned(),
                        necoherence::exact_json::JsonValue::Str(
                            "AtprotoPersonalDataServer".to_owned(),
                        ),
                    ),
                    (
                        "endpoint".to_owned(),
                        necoherence::exact_json::JsonValue::Str(intent.pds_endpoint.clone()),
                    ),
                ]),
            )]),
        ),
        ("prev".to_owned(), necoherence::exact_json::JsonValue::Null),
        (
            "sig".to_owned(),
            necoherence::exact_json::JsonValue::Str(intent.signature.clone()),
        ),
    ]);
    neco_atproto_identity::plc::SignedPlcOperation::decode_genesis(exact, "pds-pending-genesis")
}

#[derive(Clone)]
pub struct PersistentStateStore {
    metadata_read: Arc<dyn PdsMetadataRead>,
    metadata_write: Arc<dyn PdsMetadataWrite>,
    blobs_read: Arc<dyn BlobRead>,
    blobs_write: Arc<dyn BlobWrite>,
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
        let directory = directory.as_ref();
        fs::create_dir_all(directory).map_err(|err| {
            PersistenceFailure::io_with_source(
                "create storage directory",
                directory.display().to_string(),
                err,
            )
        })?;
        reject_symlink(directory)?;
        let redb =
            Arc::new(RedbMetadataStore::open(directory).map_err(PersistenceFailure::from_storage)?);
        Self::open_from_redb(directory, redb)
    }

    pub(crate) fn open_from_redb(
        directory: impl AsRef<Path>,
        redb: Arc<RedbMetadataStore>,
    ) -> Result<Self, PersistenceFailure> {
        let directory = directory.as_ref().to_path_buf();
        let fs_blobs = Arc::new(
            FsBlobStore::open(directory.join("blobs")).map_err(PersistenceFailure::from_storage)?,
        );
        let blocks = SharedBlockStore::open_file(directory.join("repository-blocks"))?;
        let metadata_read: Arc<dyn PdsMetadataRead> = Arc::clone(&redb) as Arc<dyn PdsMetadataRead>;
        let metadata_write: Arc<dyn PdsMetadataWrite> = redb;
        let blobs_read: Arc<dyn BlobRead> = Arc::clone(&fs_blobs) as Arc<dyn BlobRead>;
        let blobs_write: Arc<dyn BlobWrite> = fs_blobs;
        Ok(Self {
            metadata_read,
            metadata_write,
            blobs_read,
            blobs_write,
            blocks,
            directory: Some(directory),
        })
    }

    pub fn in_memory() -> Result<Self, PersistenceFailure> {
        let generation = new_event_generation_identity(Path::new("memory"))?;
        let mem_meta = Arc::new(MemoryMetadataStore::with_generation(generation));
        let mem_blobs = Arc::new(MemoryBlobStore::new());
        let blocks = SharedBlockStore::in_memory();
        let metadata_read: Arc<dyn PdsMetadataRead> =
            Arc::clone(&mem_meta) as Arc<dyn PdsMetadataRead>;
        let metadata_write: Arc<dyn PdsMetadataWrite> = mem_meta;
        let blobs_read: Arc<dyn BlobRead> = Arc::clone(&mem_blobs) as Arc<dyn BlobRead>;
        let blobs_write: Arc<dyn BlobWrite> = mem_blobs;
        Ok(Self {
            metadata_read,
            metadata_write,
            blobs_read,
            blobs_write,
            blocks,
            directory: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_parts(
        metadata_write: Arc<dyn PdsMetadataWrite>,
        blobs_write: Arc<dyn BlobWrite>,
        blocks: SharedBlockStore,
    ) -> Result<Self, PersistenceFailure> {
        let metadata_read: Arc<dyn PdsMetadataRead> =
            Arc::clone(&metadata_write) as Arc<dyn PdsMetadataRead>;
        let blobs_read: Arc<dyn BlobRead> = Arc::clone(&blobs_write) as Arc<dyn BlobRead>;
        let store = Self {
            metadata_read,
            metadata_write,
            blobs_read,
            blobs_write,
            blocks,
            directory: None,
        };
        store.ensure_event_generation(Path::new("memory"))?;
        Ok(store)
    }

    #[cfg(test)]
    fn ensure_event_generation(&self, label: &Path) -> Result<(), PersistenceFailure> {
        let current = self
            .metadata_read
            .event_generation_identity()
            .map_err(PersistenceFailure::from_storage)?;
        if current.is_empty() {
            let generation = match self.list_events_since(0, 1)?.into_iter().next() {
                Some(event) => event.generation_identity().to_owned(),
                None => new_event_generation_identity(label)?,
            };
            self.metadata_write
                .set_event_generation_identity(&generation)
                .map_err(PersistenceFailure::from_storage)?;
        }
        Ok(())
    }

    pub fn metadata(&self) -> &Arc<dyn PdsMetadataRead> {
        &self.metadata_read
    }

    pub(crate) fn metadata_read(&self) -> &Arc<dyn PdsMetadataRead> {
        &self.metadata_read
    }

    pub(crate) fn metadata_write(&self) -> &Arc<dyn PdsMetadataWrite> {
        &self.metadata_write
    }

    pub fn blobs(&self) -> &Arc<dyn BlobRead> {
        &self.blobs_read
    }

    pub(crate) fn blobs_read(&self) -> &Arc<dyn BlobRead> {
        &self.blobs_read
    }

    pub fn blocks(&self) -> BlockReader {
        self.block_reader()
    }

    pub(crate) fn shared_blocks(&self) -> &SharedBlockStore {
        &self.blocks
    }

    pub fn block_reader(&self) -> BlockReader {
        BlockReader::new(self.blocks.clone())
    }

    pub fn directory(&self) -> Option<&Path> {
        self.directory.as_deref()
    }

    pub fn repository_blocks_directory(&self) -> Option<PathBuf> {
        self.directory.as_ref().map(|d| d.join("repository-blocks"))
    }

    pub fn schema_version(&self) -> Result<u32, PersistenceFailure> {
        self.metadata_read
            .schema_version()
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn event_generation_identity(&self) -> Result<String, PersistenceFailure> {
        self.metadata_read
            .event_generation_identity()
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn read_metrics(&self) -> StorageReadMetrics {
        self.metadata_read.read_metrics()
    }

    pub fn inspect_stats(&self) -> Result<MetadataTableStats, PersistenceFailure> {
        self.metadata_read
            .inspect_stats()
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn get_account(&self, did: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        self.metadata_read
            .get_kv(TABLE_ACCOUNTS, did)
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn all_accounts(&self) -> Result<Vec<(String, Vec<u8>)>, PersistenceFailure> {
        self.metadata_read
            .list_kv(TABLE_ACCOUNTS)
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn resolve_handle(&self, handle: &str) -> Result<Option<String>, PersistenceFailure> {
        self.metadata_read
            .resolve_handle(handle)
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn get_session(&self, token_hash: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        self.metadata_read
            .get_kv(TABLE_SESSIONS, token_hash)
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn session_hashes_for_did(&self, did: &str) -> Result<Vec<String>, PersistenceFailure> {
        self.metadata_read
            .list_session_hashes_for_did(did)
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn sessions_for_did(
        &self,
        did: &str,
    ) -> Result<BTreeMap<String, Vec<u8>>, PersistenceFailure> {
        let hashes = self
            .metadata_read
            .list_session_hashes_for_did(did)
            .map_err(PersistenceFailure::from_storage)?;
        let mut out = BTreeMap::new();
        for hash in hashes {
            if let Some(bytes) = self
                .metadata_read
                .get_kv(TABLE_SESSIONS, &hash)
                .map_err(PersistenceFailure::from_storage)?
            {
                out.insert(hash, bytes);
            }
        }
        Ok(out)
    }

    pub fn get_preferences(&self, did: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        self.metadata_read
            .get_kv(TABLE_ACCOUNT_PREFERENCES, did)
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn get_repo_head(&self, did: &str) -> Result<Option<RepoHead>, PersistenceFailure> {
        self.get_json(TABLE_REPO_HEADS, did, "decode repo head")
    }

    pub fn all_repo_heads(&self) -> Result<BTreeMap<String, RepoHead>, PersistenceFailure> {
        self.list_json_map(TABLE_REPO_HEADS, "decode repo head")
    }

    pub(crate) fn put_blob(&self, cid: &str, data: &[u8]) -> Result<(), PersistenceFailure> {
        self.blobs_write
            .put_blob(cid, data)
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn get_blob(&self, cid: &str) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        self.blobs_read
            .get_blob(cid)
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn has_blob(&self, cid: &str) -> Result<bool, PersistenceFailure> {
        self.blobs_read
            .has_blob(cid)
            .map_err(PersistenceFailure::from_storage)
    }

    #[cfg(test)]
    pub(crate) fn delete_blob(&self, cid: &str) -> Result<(), PersistenceFailure> {
        self.blobs_write
            .delete_blob(cid)
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn get_notifications(
        &self,
        recipient_did: &str,
    ) -> Result<Vec<StoredNotification>, PersistenceFailure> {
        Ok(self
            .get_json(TABLE_NOTIFICATIONS, recipient_did, "decode notifications")?
            .unwrap_or_default())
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

    pub fn get_signing_key_reference(
        &self,
        did: &str,
    ) -> Result<Option<String>, PersistenceFailure> {
        let Some(bytes) = self
            .metadata_read
            .get_kv(TABLE_SIGNING_KEY_REFS, did)
            .map_err(PersistenceFailure::from_storage)?
        else {
            return Ok(None);
        };
        String::from_utf8(bytes).map(Some).map_err(|err| {
            PersistenceFailure::decode_with_source("decode signing key ref", did, err)
        })
    }

    pub fn all_signing_key_references(
        &self,
    ) -> Result<BTreeMap<String, String>, PersistenceFailure> {
        let mut out = BTreeMap::new();
        for (k, v) in self
            .metadata_read
            .list_kv(TABLE_SIGNING_KEY_REFS)
            .map_err(PersistenceFailure::from_storage)?
        {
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
        self.metadata_read
            .get_kv(TABLE_DID_DOC_RECEIPTS, did)
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn all_did_document_receipts(
        &self,
    ) -> Result<BTreeMap<String, Vec<u8>>, PersistenceFailure> {
        Ok(self
            .metadata_read
            .list_kv(TABLE_DID_DOC_RECEIPTS)
            .map_err(PersistenceFailure::from_storage)?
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

    pub fn all_pending_plc_updates(
        &self,
    ) -> Result<BTreeMap<String, PendingPlcUpdate>, PersistenceFailure> {
        self.list_json_map(TABLE_PENDING_PLC_UPDATES, "decode pending plc update")
    }

    pub fn all_plc_genesis_rejections(
        &self,
    ) -> Result<Vec<PlcGenesisRejection>, PersistenceFailure> {
        Ok(self
            .list_json_map::<PlcGenesisRejection>(
                TABLE_PLC_GENESIS_REJECTIONS,
                "decode plc genesis rejection",
            )?
            .into_values()
            .collect())
    }

    pub fn get_repository_retention(
        &self,
        did: &str,
    ) -> Result<Option<RepositoryRetention>, PersistenceFailure> {
        self.get_json(TABLE_REPO_RETENTION, did, "decode repository retention")
    }

    pub fn get_repo_journal(&self) -> Result<Option<RepoTransactionJournal>, PersistenceFailure> {
        self.get_json(TABLE_JOURNALS, JOURNAL_KEY_REPO, "decode repo journal")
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

    pub fn find_event(&self, identity: &str) -> Result<Option<DurableEvent>, PersistenceFailure> {
        self.metadata_read
            .find_event(identity)
            .map_err(PersistenceFailure::from_storage)
    }

    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub fn find_event_by_intent(
        &self,
        intent_id: &str,
        did: &str,
        kind: &str,
    ) -> Result<Option<DurableEvent>, PersistenceFailure> {
        let key = intent_event_identity_key(intent_id, did, kind);
        let Some(event) = self.find_event(&key)? else {
            return Ok(None);
        };
        if event.creation_intent_id() == Some(intent_id)
            && event.kind() == kind
            && event
                .coverage()
                .repositories()
                .iter()
                .any(|entry| entry == did)
        {
            Ok(Some(event))
        } else {
            Ok(None)
        }
    }

    pub fn get_event_by_seq(&self, seq: u64) -> Result<Option<DurableEvent>, PersistenceFailure> {
        self.metadata_read
            .get_event_by_seq(seq)
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn list_events_since(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<DurableEvent>, PersistenceFailure> {
        self.metadata_read
            .list_events_since(after_seq, limit)
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn all_events(&self) -> Result<Vec<DurableEvent>, PersistenceFailure> {
        self.metadata_read
            .all_events()
            .map_err(PersistenceFailure::from_storage)
    }

    pub fn last_event_seq(&self) -> Result<u64, PersistenceFailure> {
        self.metadata_read
            .last_seq()
            .map_err(PersistenceFailure::from_storage)
    }

    pub(crate) fn write_block(
        &self,
        cid: &str,
        block: &StoredBlock,
    ) -> Result<(), PersistenceFailure> {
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

    fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        table: &'static str,
        key: &str,
        op: &'static str,
    ) -> Result<Option<T>, PersistenceFailure> {
        let Some(bytes) = self
            .metadata_read
            .get_kv(table, key)
            .map_err(PersistenceFailure::from_storage)?
        else {
            return Ok(None);
        };
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|err| PersistenceFailure::decode_with_source(op, key, err))
    }

    fn list_json_map<T: for<'de> Deserialize<'de>>(
        &self,
        table: &'static str,
        op: &'static str,
    ) -> Result<BTreeMap<String, T>, PersistenceFailure> {
        let mut out = BTreeMap::new();
        for (key, bytes) in self
            .metadata_read
            .list_kv(table)
            .map_err(PersistenceFailure::from_storage)?
        {
            let value = serde_json::from_slice(&bytes)
                .map_err(|err| PersistenceFailure::decode_with_source(op, &key, err))?;
            out.insert(key, value);
        }
        Ok(out)
    }
}

fn new_event_generation_identity_at(
    directory: &Path,
    now: std::time::SystemTime,
) -> Result<String, PersistenceFailure> {
    static GENERATION_COUNTER: AtomicU64 = AtomicU64::new(1);
    let now_nanos = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|cause| {
            PersistenceFailure::EventIdentity(neco_atproto_sync::PdsEventFailure::Clock(cause))
        })?
        .as_nanos();
    let counter = GENERATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let source = format!(
        "persistent-store-generation-v1\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        directory.display(),
        std::process::id(),
        now_nanos,
        counter
    );
    sha256_hex(source.as_bytes()).map_err(PersistenceFailure::Hash)
}

pub(crate) fn new_event_generation_identity(
    directory: &Path,
) -> Result<String, PersistenceFailure> {
    new_event_generation_identity_at(directory, std::time::SystemTime::now())
}

pub(crate) fn extract_session_did(bytes: &[u8]) -> Option<String> {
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
        PersistenceFailure::decode_with_source("decode account handle", "account", err)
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
    let value = crate::contracts::parse_exact_json_bytes(bytes)
        .map_err(|error| PersistenceFailure::decode_with_source("validate account", did, error))?;
    let stored_did = value
        .get("did")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .ok_or_else(|| {
            PersistenceFailure::decode("validate account", did, "account DID is absent")
        })?;
    if stored_did != did {
        return Err(PersistenceFailure::decode(
            "validate account",
            did,
            "account DID is inconsistent",
        ));
    }
    neco_atproto_core::Did::new(stored_did)
        .map_err(|err| PersistenceFailure::decode_with_source("validate account", did, err))?;
    let handle = value
        .get("handle")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .ok_or_else(|| {
            PersistenceFailure::decode("validate account", did, "account handle is absent")
        })?;
    neco_atproto_core::Handle::new(handle)
        .map_err(|err| PersistenceFailure::decode_with_source("validate account", did, err))?;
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
    let indexed_at = value
        .get("indexedAt")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .ok_or_else(|| {
            PersistenceFailure::decode("validate account", did, "account indexedAt is absent")
        })?;
    neco_atproto_core::Datetime::new(indexed_at)
        .map_err(|err| PersistenceFailure::decode_with_source("validate account", did, err))?;
    let serde_value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| PersistenceFailure::decode_with_source("validate account", did, error))?;
    let declaration: crate::account_lifecycle::AccountDeclaration = serde_json::from_value(
        serde_value
            .get("stateDeclaration")
            .cloned()
            .ok_or_else(|| {
                PersistenceFailure::decode(
                    "validate account",
                    did,
                    "account stateDeclaration is absent",
                )
            })?,
    )
    .map_err(|error| PersistenceFailure::decode_with_source("validate account", did, error))?;
    let availability = crate::account_lifecycle::derive_availability(&declaration)
        .map_err(|error| PersistenceFailure::decode_with_source("validate account", did, error))?;
    if declaration.did.as_str() != did || availability.receipt().did() != did {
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
            PersistenceFailure::decode_with_source("validate authority receipt", did, error)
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
    if required_text("did")? != did || required_text("keyIdentity")?.len() != 64 {
        return Err(PersistenceFailure::decode(
            "validate authority receipt",
            did,
            "account authority receipt differs from account state",
        ));
    }
    neco_atproto_identity::did_key::parse_did_key(required_text("didKey")?).map_err(|err| {
        PersistenceFailure::decode_with_source("validate authority receipt", did, err)
    })?;
    neco_atproto_core::Cid::new(required_text("documentRevision")?).map_err(|err| {
        PersistenceFailure::decode_with_source("validate authority receipt", did, err)
    })?;
    neco_atproto_core::Cid::new(required_text("documentCid")?).map_err(|err| {
        PersistenceFailure::decode_with_source("validate authority receipt", did, err)
    })?;
    if receipt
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
        PersistenceFailure::decode_with_source("validate session", "session", error)
    })?;
    let did = value
        .get("did")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .ok_or_else(|| {
            PersistenceFailure::decode("validate session", "session", "session DID is absent")
        })?;
    neco_atproto_core::Did::new(did)
        .map_err(|err| PersistenceFailure::decode_with_source("validate session", did, err))?;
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
    if handle != intent.handle {
        return Err(PersistenceFailure::decode(
            "validate pending plc genesis",
            handle,
            "pending PLC genesis is invalid",
        ));
    }
    neco_atproto_core::Handle::new(handle).map_err(|err| {
        PersistenceFailure::decode_with_source("validate pending plc genesis", handle, err)
    })?;
    neco_atproto_core::Did::new(&intent.did).map_err(|err| {
        PersistenceFailure::decode_with_source("validate pending plc genesis", handle, err)
    })?;
    if intent.pds_endpoint.is_empty() {
        return Err(PersistenceFailure::decode(
            "validate pending plc genesis",
            handle,
            "pending PLC genesis is invalid",
        ));
    }
    neco_atproto_identity::did_key::parse_did_key(&intent.rotation_did_key).map_err(|err| {
        PersistenceFailure::decode_with_source("validate pending plc genesis", handle, err)
    })?;
    if intent.preparation_identity.is_empty() {
        return Err(PersistenceFailure::decode(
            "validate pending plc genesis",
            handle,
            "pending PLC genesis is invalid",
        ));
    }
    neco_atproto_identity::did_key::parse_did_key(&intent.repository_did_key).map_err(|err| {
        PersistenceFailure::decode_with_source("validate pending plc genesis", handle, err)
    })?;
    if intent.signature.is_empty()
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
                        .map_err(|err| {
                            PersistenceFailure::decode_with_source(
                                "validate pending plc genesis",
                                handle,
                                err,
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
        PersistenceFailure::decode_with_source("validate pending plc genesis", handle, error)
    })?;
    let expected_intent_id = compute_plc_genesis_intent_id(&operation)?;
    if intent.intent_id != expected_intent_id {
        return Err(PersistenceFailure::decode(
            "validate pending plc genesis",
            handle,
            "pending PLC genesis intent_id differs from operation digest",
        ));
    }
    let state = neco_atproto_identity::plc::VerifiedPlcState::from_genesis(&operation).map_err(
        |error| {
            PersistenceFailure::decode_with_source("validate pending plc genesis", handle, error)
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
        PersistenceFailure::decode_with_source("validate pending plc genesis", handle, error)
    })?;
    let endpoint = document.pds_endpoint().map_err(|error| {
        PersistenceFailure::decode_with_source(
            "validate pending plc genesis",
            handle,
            error.clone(),
        )
    })?;
    let expected_endpoint = crate::signing::normalized_pds_endpoint(
        state.did(),
        &intent.pds_endpoint,
    )
    .map_err(|error| {
        PersistenceFailure::decode_with_source("validate pending plc genesis", handle, error)
    })?;
    if document.raw().get("alsoKnownAs")
        != Some(&necoherence::exact_json::JsonValue::Arr(vec![
            necoherence::exact_json::JsonValue::Str(format!("at://{handle}")),
        ]))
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
    if did != pending.did {
        return Err(PersistenceFailure::decode(
            "validate pending plc update",
            did,
            format!("pending PLC update is invalid for {did}"),
        ));
    }
    neco_atproto_core::Did::new(did).map_err(|err| {
        PersistenceFailure::decode_with_source("validate pending plc update", did, err)
    })?;
    if !account_exists {
        return Err(PersistenceFailure::decode(
            "validate pending plc update",
            did,
            format!("pending PLC update is invalid for {did}"),
        ));
    }
    Cid::new(&pending.cid).map_err(|err| {
        PersistenceFailure::decode_with_source("validate pending plc update", did, err)
    })?;
    Cid::new(&pending.previous_cid).map_err(|err| {
        PersistenceFailure::decode_with_source("validate pending plc update", did, err)
    })?;
    if pending
        .operation
        .get("type")
        .and_then(serde_json::Value::as_str)
        != Some("plc_operation")
        || !pending
            .operation
            .get("sig")
            .is_some_and(serde_json::Value::is_string)
        || pending
            .operation
            .get("prev")
            .and_then(serde_json::Value::as_str)
            != Some(pending.previous_cid.as_str())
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
        PersistenceFailure::inconsistent_journal(
            "repository event proof has a different subject kind",
        )
    })?;
    let commit_cid = Cid::new(repository_receipt.subject_identity()).map_err(|err| {
        PersistenceFailure::decode_with_source(
            "verify repository event",
            repository_receipt.subject_identity(),
            err,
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
        PersistenceFailure::decode_with_source("decode event commit", commit_cid.as_str(), error)
    })?;
    let (receipt, witness) = neco_atproto_sync::verify_repository_event_local(
        store,
        event.event_identity(),
        &commit_cid,
        commit.prev(),
        event.payload(),
    )
    .map_err(|error| {
        PersistenceFailure::decode_with_source(
            "verify repository event",
            commit_cid.as_str(),
            error,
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
            PersistenceFailure::decode_with_source(
                "derive repository ops",
                commit_cid.as_str(),
                err,
            )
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
        return Err(PersistenceFailure::inconsistent_head(
            "head DID differs from key",
        ));
    }
    let commit_cid = Cid::new(&head.commit_cid).map_err(|err| {
        PersistenceFailure::inconsistent_head_with_source("commit CID is invalid", err)
    })?;
    let commit_bytes = store
        .read_block(&commit_cid)
        .map_err(|error| {
            PersistenceFailure::inconsistent_head_with_source("read commit block", error)
        })?
        .ok_or_else(|| PersistenceFailure::inconsistent_head("commit block is absent"))?;
    let computed_cid =
        cid_multibase(neco_cid::Codec::DagCbor, &commit_bytes).map_err(PersistenceFailure::Hash)?;
    if computed_cid != head.commit_cid {
        return Err(PersistenceFailure::inconsistent_head(
            "commit block bytes do not match commit CID",
        ));
    }
    let commit = CommitData::decode(&commit_bytes).map_err(|error| {
        PersistenceFailure::inconsistent_head_with_source("commit decode failed", error)
    })?;
    if commit.did().as_str() != did || commit.rev().as_str() != head.revision {
        return Err(PersistenceFailure::inconsistent_head(
            "commit DID or revision differs from head",
        ));
    }
    let root_bytes = store
        .read_block(commit.data())
        .map_err(|error| {
            PersistenceFailure::inconsistent_head_with_source("read MST root block", error)
        })?
        .ok_or_else(|| PersistenceFailure::inconsistent_head("MST root block is absent"))?;
    neco_atproto_repo::mst::MstNodeDecoder::decode_node(&DagCborMstDecoder, &root_bytes).map_err(
        |error| PersistenceFailure::inconsistent_head_with_source("MST root decode failed", error),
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
        return Err(PersistenceFailure::inconsistent_head(
            "head DID differs from key",
        ));
    }
    let commit_cid = Cid::new(&head.commit_cid).map_err(|err| {
        PersistenceFailure::inconsistent_head_with_source("commit CID is invalid", err)
    })?;
    let commit_bytes = store
        .read_block(&commit_cid)
        .map_err(|error| {
            PersistenceFailure::inconsistent_head_with_source("read commit block", error)
        })?
        .ok_or_else(|| PersistenceFailure::inconsistent_head("commit block is absent"))?;
    let commit = CommitData::decode(&commit_bytes).map_err(|error| {
        PersistenceFailure::inconsistent_head_with_source("commit decode failed", error)
    })?;
    if commit.did().as_str() != did || commit.rev().as_str() != head.revision {
        return Err(PersistenceFailure::inconsistent_head(
            "commit DID or revision differs from head",
        ));
    }
    neco_atproto_repo::verify_mst_integrity(
        &RefBlockStore(store),
        &DagCborMstDecoder,
        commit.data(),
    )
    .map_err(|error| {
        PersistenceFailure::inconsistent_head_with_source("MST verification failed", error)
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
        return Err(PersistenceFailure::inconsistent_head(
            "reachable block declaration differs from repository closure",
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
        .map_err(|error| {
            PersistenceFailure::inconsistent_head_with_source("read commit block", error)
        })?
        .ok_or_else(|| PersistenceFailure::inconsistent_head("commit block is absent"))?;
    let commit = CommitData::decode(&commit_bytes).map_err(|error| {
        PersistenceFailure::inconsistent_head_with_source("commit decode failed", error)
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
        return Err(PersistenceFailure::inconsistent_head(
            "repository closure contains a cycle",
        ));
    }
    let bytes = store
        .read_block(cid)
        .map_err(|error| {
            PersistenceFailure::inconsistent_head_with_source("read MST block", error)
        })?
        .ok_or_else(|| {
            PersistenceFailure::inconsistent_head(format!("MST block is absent: {}", cid.as_str()))
        })?;
    let node = DagCborMstDecoder.decode_node(&bytes).map_err(|error| {
        PersistenceFailure::inconsistent_head_with_source("MST decode failed", error)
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
            return Err(PersistenceFailure::inconsistent_head(format!(
                "repository path appears more than once: {}",
                entry.key()
            )));
        }
        let record_bytes = store
            .read_block(entry.value())
            .map_err(|error| {
                PersistenceFailure::inconsistent_head_with_source("read record block", error)
            })?
            .ok_or_else(|| {
                PersistenceFailure::inconsistent_head(format!(
                    "record block is absent: {}",
                    entry.value().as_str()
                ))
            })?;
        let decoded = neco_cbor::decode_dag(&record_bytes).map_err(|error| {
            PersistenceFailure::inconsistent_head_with_source("record decode failed", error)
        })?;
        if !matches!(decoded, neco_cbor::CborValue::Map(_)) {
            return Err(PersistenceFailure::inconsistent_head(
                "record block is not a DRISL map",
            ));
        }
        if let Some(existing) = blocks.get(entry.value().as_str()) {
            if existing.bytes != record_bytes {
                return Err(PersistenceFailure::inconsistent_head(
                    "same record CID resolved to different bytes",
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
        return Err(PersistenceFailure::inconsistent_head(
            "repository closure contains a cycle",
        ));
    }
    let bytes = store
        .read_block(cid)
        .map_err(|error| {
            PersistenceFailure::inconsistent_head_with_source("read MST block", error)
        })?
        .ok_or_else(|| {
            PersistenceFailure::inconsistent_head(format!("MST block is absent: {}", cid.as_str()))
        })?;
    let node = DagCborMstDecoder.decode_node(&bytes).map_err(|error| {
        PersistenceFailure::inconsistent_head_with_source("MST decode failed", error)
    })?;
    if let Some(left) = node.left() {
        collect_mst_closure(store, left, reachable, paths)?;
    }
    for entry in node.entries() {
        if paths
            .insert(entry.key().to_owned(), entry.value().as_str().to_owned())
            .is_some()
        {
            return Err(PersistenceFailure::inconsistent_head(format!(
                "repository path appears more than once: {}",
                entry.key()
            )));
        }
        let record = store
            .read_block(entry.value())
            .map_err(|error| {
                PersistenceFailure::inconsistent_head_with_source("read record block", error)
            })?
            .ok_or_else(|| {
                PersistenceFailure::inconsistent_head(format!(
                    "record block is absent: {}",
                    entry.value().as_str()
                ))
            })?;
        let decoded = neco_cbor::decode_dag(&record).map_err(|error| {
            PersistenceFailure::inconsistent_head_with_source("record decode failed", error)
        })?;
        if !matches!(decoded, neco_cbor::CborValue::Map(_)) {
            return Err(PersistenceFailure::inconsistent_head(
                "record block is not a DRISL map",
            ));
        }
        reachable.insert(entry.value().as_str().to_owned());
        if let Some(tree) = entry.tree() {
            collect_mst_closure(store, tree, reachable, paths)?;
        }
    }
    Ok(())
}

pub(crate) fn reject_symlink_dir(path: &Path) -> Result<(), PersistenceFailure> {
    reject_symlink(path)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{
        account_lifecycle_administration, transition_persistent_account,
        AccountLifecycleAdministrationPort, AccountTransitionReceipt,
    };
    use crate::account_lifecycle::{
        transition_account, AccountAction, AccountActor, AccountDeclaration,
        AccountTransitionOutcome,
    };
    use crate::builder::PdsBuilder;
    use crate::storage_ports::MetadataBatchOp;
    use neco_atproto_core::Did;
    use neco_atproto_server_core::context::PdsContext;
    use necoherence::exact_json::JsonValue;

    fn seed_file_account_with_commit(state: &mut crate::core::PdsCore, did: &Did, handle: &str) {
        state
            .prepare_test_account_key(did)
            .expect("prepare repository key");
        state
            .store_account(&JsonValue::Obj(vec![
                ("did".into(), JsonValue::Str(did.as_str().to_owned())),
                ("unique-handle".into(), JsonValue::Str(handle.to_owned())),
                ("password-hash".into(), JsonValue::Str("hash".into())),
            ]))
            .expect("store account");
        state
            .authorize_repository_write(did, did, "fixture-session")
            .expect("authorize repository write");
        let post = JsonValue::Obj(vec![
            (
                "$type".to_owned(),
                JsonValue::Str("app.bsky.feed.post".to_owned()),
            ),
            (
                "createdAt".to_owned(),
                JsonValue::Str("2026-10-15T00:00:00Z".to_owned()),
            ),
            ("text".to_owned(), JsonValue::Str("seed record".to_owned())),
        ]);
        state
            .create_record(
                did,
                "app.bsky.feed.post",
                Some("seed"),
                &post,
                neco_atproto_repo::commit_manager::ValidateMode::Disabled,
                None,
            )
            .expect("create seed record");
    }

    fn decode_declaration(account_bytes: &[u8]) -> AccountDeclaration {
        let value: serde_json::Value = serde_json::from_slice(account_bytes).expect("account json");
        serde_json::from_value(
            value
                .get("stateDeclaration")
                .cloned()
                .expect("stateDeclaration field"),
        )
        .expect("stateDeclaration decode")
    }

    #[test]
    fn activate_account_transition_journal_rejects_non_empty_revoked_oauth_par_requests() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let app = PdsBuilder::new(Did::new("did:web:localhost").expect("server did"))
            .jwt_secret([42u8; 32])
            .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
            .data_dir(directory.path())
            .build_file_test_fixture()
            .expect("file PDS");
        let mut state = app.state.lock().expect("state lock");
        let did = Did::new("did:plc:activateparjournal").expect("account did");
        seed_file_account_with_commit(&mut state, &did, "activate-par.test");

        transition_persistent_account(
            &mut state,
            &did,
            AccountAction::Deactivate { delete_after: None },
            &AccountActor::Owner { did: did.clone() },
            None,
            "2026-07-17T00:00:00Z",
        )
        .expect("deactivate account");

        let (before_event_count, before_account_bytes) = {
            let persistent = state.store.persistent_clone().expect("persistent");
            (
                persistent.all_events().expect("before events").len(),
                persistent
                    .get_account(did.as_str())
                    .expect("before account lookup")
                    .expect("before account"),
            )
        };
        let before_declaration = decode_declaration(&before_account_bytes);

        account_lifecycle_administration(&mut state)
            .activate(&did, "activate-actor", "2026-07-17T00:00:01Z")
            .expect("activate account");

        let (activation_events, after_account_bytes, authority_receipt) = {
            let persistent = state.store.persistent_clone().expect("persistent");
            let events = persistent.all_events().expect("after events");
            assert_eq!(events.len(), before_event_count + 3);
            (
                events[before_event_count..].to_vec(),
                persistent
                    .get_account(did.as_str())
                    .expect("after account lookup")
                    .expect("after account"),
                persistent
                    .get_did_document_receipt(did.as_str())
                    .expect("authority lookup")
                    .expect("authority receipt"),
            )
        };
        let activate_actor = AccountActor::Administrator {
            identity: "activate-actor".to_owned(),
        };
        let AccountTransitionOutcome::Applied {
            next: next_declaration,
            ..
        } = transition_account(
            &before_declaration,
            &AccountAction::Activate,
            &activate_actor,
            "2026-07-17T00:00:01Z",
        )
        .expect("activate transition")
        else {
            panic!("expected applied activate transition");
        };
        let transition_receipt = AccountTransitionReceipt::from_declarations(
            &before_declaration,
            &next_declaration,
            AccountAction::Activate,
            activate_actor.capability_identity(),
            None,
            "2026-07-17T00:00:01Z",
        )
        .expect("activate transition receipt");

        let valid_journal = AccountTransitionJournal::new(
            transition_receipt,
            did.as_str().to_owned(),
            after_account_bytes,
            authority_receipt,
            activation_events,
            BTreeMap::new(),
        )
        .expect("valid activate journal");

        assert!(valid_journal
            .clone()
            .with_revoked_oauth(Vec::new(), Vec::new(), Vec::new())
            .is_ok());

        let rejected = valid_journal
            .clone()
            .with_revoked_oauth(
                Vec::new(),
                Vec::new(),
                vec!["urn:ietf:params:oauth:request_uri:par-active".to_owned()],
            )
            .expect_err("activate journal must reject non-empty revoked_oauth_par_requests");
        assert!(matches!(
            rejected,
            PersistenceFailure::InconsistentJournal {
                detail: ref message,
                ..
            } if message.contains("activation transition revokes OAuth credentials")
        ));

        let mut raw_journal = serde_json::to_value(&valid_journal).expect("journal value");
        raw_journal["revoked_oauth_par_requests"] =
            serde_json::json!(["urn:ietf:params:oauth:request_uri:par-serialized"]);
        let mutated: AccountTransitionJournal =
            serde_json::from_value(raw_journal).expect("deserialize mutated journal");
        assert!(matches!(
            mutated.validate(),
            Err(PersistenceFailure::InconsistentJournal {
                detail: ref message,
                ..
            }) if message.contains("activation transition revokes OAuth credentials")
        ));
    }

    #[test]
    fn account_transition_crash_recovery_deletes_revoked_oauth_par_requests_atomically() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let app = PdsBuilder::new(Did::new("did:web:localhost").expect("server did"))
            .jwt_secret([42u8; 32])
            .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
            .data_dir(directory.path())
            .build_file_test_fixture()
            .expect("file PDS");
        let mut state = app.state.lock().expect("state lock");
        let did = Did::new("did:plc:parcrashrecovery").expect("account did");
        seed_file_account_with_commit(&mut state, &did, "par-crash.test");

        let (before_events, before_account_bytes) = {
            let persistent = state.store.persistent_clone().expect("persistent");
            (
                persistent.all_events().expect("before events"),
                persistent
                    .get_account(did.as_str())
                    .expect("before account lookup")
                    .expect("before account"),
            )
        };
        let before_declaration = decode_declaration(&before_account_bytes);
        let deactivate_actor = AccountActor::Owner { did: did.clone() };

        transition_persistent_account(
            &mut state,
            &did,
            AccountAction::Deactivate { delete_after: None },
            &deactivate_actor,
            None,
            "2026-07-17T00:00:00Z",
        )
        .expect("deactivate account");

        let (event, after_account_bytes, authority_receipt) = {
            let persistent = state.store.persistent_clone().expect("persistent");
            let events = persistent.all_events().expect("after events");
            assert_eq!(events.len(), before_events.len() + 1);
            (
                events.last().expect("account event").clone(),
                persistent
                    .get_account(did.as_str())
                    .expect("after account lookup")
                    .expect("after account"),
                persistent
                    .get_did_document_receipt(did.as_str())
                    .expect("authority lookup")
                    .expect("authority receipt"),
            )
        };
        let AccountTransitionOutcome::Applied {
            next: next_declaration,
            ..
        } = transition_account(
            &before_declaration,
            &AccountAction::Deactivate { delete_after: None },
            &deactivate_actor,
            "2026-07-17T00:00:00Z",
        )
        .expect("deactivate transition")
        else {
            panic!("expected applied deactivate transition");
        };
        let transition_receipt = AccountTransitionReceipt::from_declarations(
            &before_declaration,
            &next_declaration,
            AccountAction::Deactivate { delete_after: None },
            deactivate_actor.capability_identity(),
            None,
            "2026-07-17T00:00:00Z",
        )
        .expect("deactivate transition receipt");

        let par_revoked_1 = "urn:ietf:params:oauth:request_uri:revoked-1";
        let par_revoked_2 = "urn:ietf:params:oauth:request_uri:revoked-2";
        let par_unrelated = "urn:ietf:params:oauth:request_uri:keep-other";

        for stage in [
            AccountJournalStage::Prepared,
            AccountJournalStage::Published,
        ] {
            let recovery_dir = tempfile::tempdir().expect("recovery directory");
            let recovery_store =
                PersistentStateStore::open(recovery_dir.path()).expect("open recovery store");
            let mut seed_ops = Vec::new();
            for ev in &before_events {
                let id = ev.identity().expect("ev identity");
                let bytes = crate::event_codec::encode_event(ev).expect("encode ev");
                seed_ops.push(MetadataBatchOp::ImportEvent {
                    seq: ev.cursor(),
                    identity: id.clone(),
                    bytes,
                });
                seed_ops.push(MetadataBatchOp::PutEventIdentityIndex {
                    identity: id,
                    seq: ev.cursor(),
                });
            }
            if !seed_ops.is_empty() {
                recovery_store
                    .metadata_write()
                    .apply_batch(&seed_ops)
                    .expect("seed before events");
            }
            match stage {
                AccountJournalStage::Prepared => {
                    recovery_store
                        .metadata_write()
                        .put_account_with_handle(
                            did.as_str(),
                            "par-crash.test",
                            &before_account_bytes,
                        )
                        .expect("seed before account");
                }
                AccountJournalStage::Published => {
                    recovery_store
                        .metadata_write()
                        .put_account_with_handle(
                            did.as_str(),
                            "par-crash.test",
                            &after_account_bytes,
                        )
                        .expect("seed after account");
                    let id = event.identity().expect("event identity");
                    let bytes = crate::event_codec::encode_event(&event).expect("encode event");
                    recovery_store
                        .metadata_write()
                        .apply_batch(&[
                            MetadataBatchOp::ImportEvent {
                                seq: event.cursor(),
                                identity: id.clone(),
                                bytes,
                            },
                            MetadataBatchOp::PutEventIdentityIndex {
                                identity: id,
                                seq: event.cursor(),
                            },
                        ])
                        .expect("seed after event");
                }
            }
            recovery_store
                .metadata_write()
                .put_kv(
                    crate::storage_ports::TABLE_OAUTH_PAR_REQUESTS,
                    par_revoked_1,
                    br#"{"id":1}"#,
                )
                .expect("seed revoked par 1");
            recovery_store
                .metadata_write()
                .put_kv(
                    crate::storage_ports::TABLE_OAUTH_PAR_REQUESTS,
                    par_revoked_2,
                    br#"{"id":2}"#,
                )
                .expect("seed revoked par 2");
            recovery_store
                .metadata_write()
                .put_kv(
                    crate::storage_ports::TABLE_OAUTH_PAR_REQUESTS,
                    par_unrelated,
                    br#"{"id":3}"#,
                )
                .expect("seed unrelated par");

            let mut journal = AccountTransitionJournal::new(
                transition_receipt.clone(),
                did.as_str().to_owned(),
                after_account_bytes.clone(),
                authority_receipt.clone(),
                vec![event.clone()],
                BTreeMap::new(),
            )
            .expect("valid deactivate journal")
            .with_revoked_oauth(
                Vec::new(),
                Vec::new(),
                vec![par_revoked_1.to_owned(), par_revoked_2.to_owned()],
            )
            .expect("attach revoked PAR requests");
            journal.set_stage(stage);
            let request_identity = journal.receipt().request_identity().to_owned();
            let journal_bytes = serde_json::to_vec(&journal).expect("encode account journal");
            recovery_store
                .metadata_write()
                .put_kv(TABLE_JOURNALS, JOURNAL_KEY_ACCOUNT, &journal_bytes)
                .expect("persist account journal");
            drop(recovery_store);

            let recovered = crate::store_adapter::PdsStoreAdapter::open(recovery_dir.path())
                .expect("recover persistent store");
            assert_eq!(
                recovered
                    .get_account_by_did(did.as_str())
                    .expect("recovered account"),
                Some(after_account_bytes.clone())
            );
            assert!(recovered
                .read(|view| view.get_kv(TABLE_JOURNALS, JOURNAL_KEY_ACCOUNT))
                .expect("read")
                .expect("journal cleared")
                .is_none());
            assert!(recovered
                .metadata_store()
                .expect("metadata store")
                .get_kv(TABLE_ACCOUNT_TRANSITION_RECEIPTS, &request_identity)
                .expect("receipt lookup")
                .is_some());
            assert!(recovered
                .metadata_store()
                .expect("metadata store")
                .get_kv(
                    crate::storage_ports::TABLE_OAUTH_PAR_REQUESTS,
                    par_revoked_1
                )
                .expect("par 1 lookup")
                .is_none());
            assert!(recovered
                .metadata_store()
                .expect("metadata store")
                .get_kv(
                    crate::storage_ports::TABLE_OAUTH_PAR_REQUESTS,
                    par_revoked_2
                )
                .expect("par 2 lookup")
                .is_none());
            assert_eq!(
                recovered
                    .metadata_store()
                    .expect("metadata store")
                    .get_kv(
                        crate::storage_ports::TABLE_OAUTH_PAR_REQUESTS,
                        par_unrelated
                    )
                    .expect("unrelated par lookup")
                    .as_deref(),
                Some(br#"{"id":3}"#.as_slice())
            );
        }
    }

    #[test]
    fn event_generation_failure_keeps_system_time_source() {
        use std::error::Error;
        let before_epoch = std::time::UNIX_EPOCH - std::time::Duration::from_secs(1);
        let failure = new_event_generation_identity_at(Path::new("memory"), before_epoch)
            .expect_err("clock before Unix epoch must fail");
        assert!(matches!(
            failure,
            PersistenceFailure::EventIdentity(neco_atproto_sync::PdsEventFailure::Clock(_))
        ));
        assert_eq!(failure.subject(), "event_identity");
        let event_err = failure.source().expect("event identity source");
        assert!(event_err
            .source()
            .and_then(|source| source.downcast_ref::<std::time::SystemTimeError>())
            .is_some());
    }
}
