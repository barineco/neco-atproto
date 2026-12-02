//! PDS 状態のバージョン付きファイル永続化。

use neco_atproto_server_core::json::JsonValueExt;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::content_hash::{cid_multibase, sha256_hex, ContentHashFailure};
use neco_atproto_core::Cid;
use neco_atproto_repo::blockstore::{BlockStore, BlockStoreError};
use neco_atproto_repo::mst::MstNodeDecoder;
use neco_atproto_repo::{CommitData, DagCborMstDecoder};
use neco_atproto_sync::{
    DurableAccountEventReceipt, DurableEventProof, DurableEventReceipt, PdsEventAuthScope,
    PdsEventCoverage, PdsEventCursor, PdsEventIdentity, PdsEventWitness, PdsSourceGeneration,
};
use necoherence::exact_json::JsonValue;
use serde::{Deserialize, Serialize};

use crate::retention::RepositoryRetention;

pub const PDS_SCHEMA_VERSION: u32 = 6;
pub const MAX_STATE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_BLOCK_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistenceFailure {
    Io(String),
    DecodeFailure(String),
    UnsupportedSchemaVersion(u32),
    LimitExceeded(&'static str),
    CidMismatch(String),
    InconsistentHead(String),
    InconsistentJournal(String),
    LegacyAuthorityMigrationRequired,
    AccountAvailabilityMigrationRequired,
    Hash(ContentHashFailure),
    EventIdentity(neco_atproto_sync::PdsEventFailure),
}

impl core::fmt::Display for PersistenceFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(cause) => write!(formatter, "PDS data storage I/O failed: {cause}"),
            Self::DecodeFailure(cause) => write!(formatter, "PDS data decoding failed: {cause}"),
            Self::UnsupportedSchemaVersion(found) => write!(
                formatter,
                "PDS data schema version {found} is unsupported; this version supports schema version {PDS_SCHEMA_VERSION}. Specify a new data directory with --data-dir."
            ),
            Self::LimitExceeded(subject) => write!(formatter, "PDS data size limit exceeded for {subject}"),
            Self::CidMismatch(cid) => write!(formatter, "PDS block contents do not match CID {cid}"),
            Self::InconsistentHead(cause) => write!(formatter, "PDS repository head is inconsistent: {cause}"),
            Self::InconsistentJournal(cause) => write!(formatter, "PDS publication journal is inconsistent: {cause}"),
            Self::LegacyAuthorityMigrationRequired => formatter.write_str(
                "PDS legacy authority data requires migration before opening this data directory"
            ),
            Self::AccountAvailabilityMigrationRequired => formatter.write_str(
                "PDS account availability data requires migration before opening this data directory"
            ),
            Self::Hash(cause) => write!(formatter, "PDS content hash failed: {cause}"),
            Self::EventIdentity(cause) => write!(formatter, "PDS event Identity failed: {cause}"),
        }
    }
}

impl std::error::Error for PersistenceFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Hash(cause) => Some(cause),
            Self::EventIdentity(cause) => Some(cause),
            _ => None,
        }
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
                cid: Cid::new(cid).map_err(|_| {
                    PersistenceFailure::DecodeFailure("event operation CID is invalid".to_owned())
                })?,
            },
            DurableRepoOp::Update {
                path,
                prev_cid,
                cid,
            } => Self::Update {
                path: path.clone(),
                prev_cid: Cid::new(prev_cid).map_err(|_| {
                    PersistenceFailure::DecodeFailure(
                        "event operation previous CID is invalid".to_owned(),
                    )
                })?,
                cid: Cid::new(cid).map_err(|_| {
                    PersistenceFailure::DecodeFailure("event operation CID is invalid".to_owned())
                })?,
            },
            DurableRepoOp::Delete { path, prev_cid } => Self::Delete {
                path: path.clone(),
                prev_cid: Cid::new(prev_cid).map_err(|_| {
                    PersistenceFailure::DecodeFailure(
                        "event operation previous CID is invalid".to_owned(),
                    )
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
            return Err(PersistenceFailure::DecodeFailure(
                "stored notification is invalid".to_owned(),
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
            return Err(PersistenceFailure::DecodeFailure(
                "event provenance, generation, cursor, coverage, or authorization differs"
                    .to_owned(),
            ));
        }
        self.event_witness
            .verify_proof(&self.identity, &self.proof)
            .map_err(|error| {
                PersistenceFailure::DecodeFailure(format!("event Witness failed: {error}"))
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoTransactionJournal {
    pub identity: String,
    pub did: String,
    pub old_head: Option<RepoHead>,
    pub new_head: RepoHead,
    pub blocks: BTreeMap<String, StoredBlock>,
    pub blobs: BTreeMap<String, Vec<u8>>,
    pub notifications: BTreeMap<String, Vec<StoredNotification>>,
    pub event: DurableEvent,
    pub stage: JournalStage,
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
        let authority: serde_json::Value = serde_json::from_slice(authority_receipt)
            .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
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
            stage: AccountJournalStage::Prepared,
        };
        journal.validate()?;
        Ok(journal)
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
            .expect("account event kind was verified");
        self.receipt
            .verify_publication(account_event)
            .map_err(|error| PersistenceFailure::InconsistentJournal(error.to_string()))?;
        let did = neco_atproto_core::Did::new(&self.did).map_err(|_| {
            PersistenceFailure::InconsistentJournal("account journal DID is invalid".to_owned())
        })?;
        let stored: serde_json::Value = serde_json::from_slice(&self.account_bytes)
            .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
        let stored_availability: crate::account::AccountAvailability =
            serde_json::from_value(stored.get("availability").cloned().ok_or_else(|| {
                PersistenceFailure::InconsistentJournal(
                    "account journal availability is absent".to_owned(),
                )
            })?)
            .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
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
                            PersistenceFailure::DecodeFailure(format!("session: {error:?}"))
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdsPersistentState {
    pub schema_version: u32,
    #[serde(default)]
    pub event_generation_identity: String,
    pub accounts: BTreeMap<String, Vec<u8>>,
    pub sessions: BTreeMap<String, Vec<u8>>,
    #[serde(default)]
    pub account_preferences: BTreeMap<String, Vec<u8>>,
    pub repo_heads: BTreeMap<String, RepoHead>,
    pub repo_blocks: BTreeMap<String, StoredBlock>,
    pub repo_records: BTreeMap<String, Vec<u8>>,
    pub blobs: BTreeMap<String, Vec<u8>>,
    #[serde(default)]
    pub notifications: BTreeMap<String, Vec<StoredNotification>>,
    pub events: Vec<DurableEvent>,
    #[serde(default)]
    pub inactive_import_candidates:
        BTreeMap<String, crate::inactive_import::InactiveImportCandidate>,
    #[serde(default)]
    pub missing_blob_inventory_snapshots:
        BTreeMap<String, crate::inactive_import::MissingBlobInventorySnapshot>,
    pub signing_key_references: BTreeMap<String, String>,
    pub did_document_receipts: BTreeMap<String, Vec<u8>>,
    #[serde(default)]
    pub pending_plc_geneses: BTreeMap<String, PendingPlcGenesis>,
    #[serde(default)]
    pub pending_plc_updates: BTreeMap<String, PendingPlcUpdate>,
    pub repository_retention: BTreeMap<String, RepositoryRetention>,
    pub journal: Option<RepoTransactionJournal>,
    #[serde(default)]
    pub account_journal: Option<AccountTransitionJournal>,
    #[serde(default)]
    pub account_transition_receipts: BTreeMap<String, crate::account::AccountTransitionReceipt>,
    #[serde(default)]
    pub account_deletion_tokens: BTreeMap<String, crate::account::EmailTokenRecord>,
    #[serde(default)]
    pub plc_operation_tokens: BTreeMap<String, crate::account::EmailTokenRecord>,
    #[serde(default)]
    pub activation_event_receipts: BTreeMap<String, ActivationEventReceipt>,
    #[serde(default)]
    pub hosting_action_receipts: BTreeMap<String, crate::hosting::HostingActionReceipt>,
}

impl Default for PdsPersistentState {
    fn default() -> Self {
        Self {
            schema_version: PDS_SCHEMA_VERSION,
            event_generation_identity: String::new(),
            accounts: BTreeMap::new(),
            sessions: BTreeMap::new(),
            account_preferences: BTreeMap::new(),
            repo_heads: BTreeMap::new(),
            repo_blocks: BTreeMap::new(),
            repo_records: BTreeMap::new(),
            blobs: BTreeMap::new(),
            notifications: BTreeMap::new(),
            events: Vec::new(),
            inactive_import_candidates: BTreeMap::new(),
            missing_blob_inventory_snapshots: BTreeMap::new(),
            signing_key_references: BTreeMap::new(),
            did_document_receipts: BTreeMap::new(),
            pending_plc_geneses: BTreeMap::new(),
            pending_plc_updates: BTreeMap::new(),
            repository_retention: BTreeMap::new(),
            journal: None,
            account_journal: None,
            account_transition_receipts: BTreeMap::new(),
            account_deletion_tokens: BTreeMap::new(),
            plc_operation_tokens: BTreeMap::new(),
            activation_event_receipts: BTreeMap::new(),
            hosting_action_receipts: BTreeMap::new(),
        }
    }
}

fn authority_follows_identity_update(
    events: &[DurableEvent],
    did: &str,
    published: Option<&[u8]>,
    current: Option<&[u8]>,
    publication_event: Option<&str>,
) -> Result<bool, PersistenceFailure> {
    let (Some(published), Some(current), Some(publication_event)) =
        (published, current, publication_event)
    else {
        return Ok(false);
    };
    let Ok(mut published) = serde_json::from_slice::<serde_json::Value>(published) else {
        return Ok(false);
    };
    let Ok(mut current) = serde_json::from_slice::<serde_json::Value>(current) else {
        return Ok(false);
    };
    if current["documentCid"] != current["documentRevision"] {
        return Ok(false);
    }
    let Some(revision) = current["documentRevision"].as_str().map(str::to_owned) else {
        return Ok(false);
    };
    let Some(publication_cursor) = find_event(events, publication_event)?.map(DurableEvent::cursor)
    else {
        return Ok(false);
    };
    for field in ["documentRevision", "documentCid"] {
        let Some(published) = published.as_object_mut() else {
            return Ok(false);
        };
        published.remove(field);
        let Some(current) = current.as_object_mut() else {
            return Ok(false);
        };
        current.remove(field);
    }
    Ok(published == current
        && events.iter().any(|event| {
            event.cursor() > publication_cursor
                && event.subject_revision() == revision
                && matches!(event.proof(), DurableEventProof::Identity(proof) if proof.did() == did)
        }))
}

pub(crate) fn find_event<'a>(
    events: &'a [DurableEvent],
    identity: &str,
) -> Result<Option<&'a DurableEvent>, PersistenceFailure> {
    for event in events {
        if event
            .identity()
            .map_err(PersistenceFailure::EventIdentity)?
            == identity
        {
            return Ok(Some(event));
        }
    }
    Ok(None)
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

impl PdsPersistentState {
    pub fn validate(&self) -> Result<(), PersistenceFailure> {
        if self.schema_version != PDS_SCHEMA_VERSION {
            return Err(PersistenceFailure::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }
        if self.event_generation_identity.is_empty() {
            return Err(PersistenceFailure::DecodeFailure(
                "event generation Identity is absent".to_owned(),
            ));
        }
        for (identity, receipt) in &self.hosting_action_receipts {
            receipt.validate().map_err(|_| {
                PersistenceFailure::DecodeFailure("hosting action receipt is invalid".to_owned())
            })?;
            if receipt.action_identity() != identity {
                return Err(PersistenceFailure::DecodeFailure(
                    "hosting action receipt key differs from its Identity".to_owned(),
                ));
            }
        }
        for (did, bytes) in &self.accounts {
            validate_account(did, bytes)?;
        }
        for (did, pending) in &self.pending_plc_updates {
            if did != &pending.did
                || neco_atproto_core::Did::new(did).is_err()
                || !self.accounts.contains_key(did)
                || Cid::new(&pending.cid).is_err()
                || Cid::new(&pending.previous_cid).is_err()
                || pending.operation["type"] != "plc_operation"
                || !pending.operation["sig"].is_string()
                || pending.operation["prev"].as_str() != Some(pending.previous_cid.as_str())
            {
                return Err(PersistenceFailure::DecodeFailure(format!(
                    "pending PLC update is invalid for {did}"
                )));
            }
        }
        for (handle, intent) in &self.pending_plc_geneses {
            if handle != &intent.handle
                || neco_atproto_core::Handle::new(handle).is_err()
                || neco_atproto_core::Did::new(&intent.did).is_err()
                || intent.pds_endpoint.is_empty()
                || neco_atproto_identity::did_key::parse_did_key(&intent.rotation_did_key).is_err()
                || intent.preparation_identity.is_empty()
                || neco_atproto_identity::did_key::parse_did_key(&intent.repository_did_key)
                    .is_err()
                || intent.signature.is_empty()
                || self.accounts.contains_key(&intent.did)
                || match intent.stage {
                    PlcGenesisStage::Prepared
                    | PlcGenesisStage::Submitted
                    | PlcGenesisStage::Observed => intent.bound_key_identity.is_some(),
                    PlcGenesisStage::KeyBound => {
                        intent.bound_key_identity.as_deref()
                            != Some(
                                crate::signing::RepositoryPublicKey::from_did_key_for_state(
                                    &intent.repository_did_key,
                                )
                                .map_err(|_| {
                                    PersistenceFailure::DecodeFailure(
                                        "pending PLC repository key is invalid".to_owned(),
                                    )
                                })?
                                .identity()
                                .map_err(PersistenceFailure::Hash)?
                                .as_str(),
                            )
                    }
                }
            {
                return Err(PersistenceFailure::DecodeFailure(
                    "pending PLC genesis is invalid".to_owned(),
                ));
            }
            let operation = pending_genesis_operation(intent).map_err(|error| {
                PersistenceFailure::DecodeFailure(format!("pending PLC genesis: {error:?}"))
            })?;
            let state = neco_atproto_identity::plc::VerifiedPlcState::from_genesis(&operation)
                .map_err(|error| {
                    PersistenceFailure::DecodeFailure(format!("pending PLC state: {error:?}"))
                })?;
            if state.did().as_str() != intent.did {
                return Err(PersistenceFailure::DecodeFailure(
                    "pending PLC genesis DID differs from intent".to_owned(),
                ));
            }
            let document = state.document().map_err(|error| {
                PersistenceFailure::DecodeFailure(format!("pending PLC document: {error:?}"))
            })?;
            let endpoint = document.pds_endpoint().map_err(|error| {
                PersistenceFailure::DecodeFailure(format!("pending PLC endpoint: {error:?}"))
            })?;
            let expected_endpoint =
                crate::signing::normalized_pds_endpoint(state.did(), &intent.pds_endpoint)
                    .map_err(|error| {
                        PersistenceFailure::DecodeFailure(format!(
                            "pending PLC endpoint: {error:?}"
                        ))
                    })?;
            if document.raw()["alsoKnownAs"] != serde_json::json!([format!("at://{handle}")])
                || endpoint != Some(expected_endpoint.as_str())
            {
                return Err(PersistenceFailure::DecodeFailure(
                    "pending PLC genesis document differs from intent".to_owned(),
                ));
            }
        }
        for bytes in self.sessions.values() {
            validate_session(bytes)?;
        }
        for (did, bytes) in &self.account_preferences {
            if neco_atproto_core::Did::new(did).is_err()
                || !self.accounts.contains_key(did)
                || crate::contracts::parse_exact_json_bytes(bytes)
                    .ok()
                    .and_then(|value| value.get("preferences").cloned())
                    .and_then(|value| value.as_array().map(|_| ()))
                    .is_none()
            {
                return Err(PersistenceFailure::DecodeFailure(
                    "account preferences are invalid".to_owned(),
                ));
            }
        }
        for (cid, block) in &self.repo_blocks {
            validate_block(cid, block)?;
        }
        for (cid, bytes) in &self.blobs {
            validate_raw(cid, bytes)?;
        }
        for (recipient_did, notifications) in &self.notifications {
            if neco_atproto_core::Did::new(recipient_did).is_err()
                || notifications.iter().any(|notification| {
                    notification.recipient_did != *recipient_did || notification.validate().is_err()
                })
            {
                return Err(PersistenceFailure::DecodeFailure(
                    "notifications are invalid".to_owned(),
                ));
            }
        }
        for (did, candidate) in &self.inactive_import_candidates {
            candidate
                .validate()
                .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
            if candidate.authority_receipt().did() != did {
                return Err(PersistenceFailure::DecodeFailure(
                    "inactive import candidate is invalid".to_owned(),
                ));
            }
            self.missing_blob_inventory_snapshots
                .get(did)
                .ok_or_else(|| {
                    PersistenceFailure::DecodeFailure(
                        "missing blob inventory snapshot is absent".to_owned(),
                    )
                })?
                .validate(candidate)
                .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
            let roots = self.repository_retention.get(did).ok_or_else(|| {
                PersistenceFailure::DecodeFailure(
                    "inactive import candidate retention is absent".to_owned(),
                )
            })?;
            let owner = crate::retention::RetentionOwner::InactiveImportCandidate(
                candidate.identity().to_owned(),
            );
            if !roots.owners().any(|candidate| candidate == &owner)
                || candidate.block_cids().any(|cid| !roots.retained_block(cid))
                || candidate.blob_cids().any(|cid| !roots.retained_blob(&cid))
            {
                return Err(PersistenceFailure::DecodeFailure(
                    "inactive import candidate retention owner is absent".to_owned(),
                ));
            }
        }
        if self
            .missing_blob_inventory_snapshots
            .keys()
            .any(|did| !self.inactive_import_candidates.contains_key(did))
        {
            return Err(PersistenceFailure::DecodeFailure(
                "missing blob inventory snapshot has no candidate".to_owned(),
            ));
        }
        for (did, head) in &self.repo_heads {
            validate_head(did, head, &self.repo_blocks)?;
        }
        for event in &self.events {
            event.validate()?;
            if matches!(event.proof(), DurableEventProof::Repository(_)) {
                verify_durable_repository_event(event, &self.repo_blocks)?;
            }
        }
        let mut event_ids = std::collections::BTreeSet::new();
        let mut generation_max = BTreeMap::<String, u64>::new();
        let mut closed_generations = std::collections::BTreeSet::new();
        let mut current_generation: Option<String> = None;
        for event in &self.events {
            if !event_ids.insert(
                event
                    .identity()
                    .map_err(PersistenceFailure::EventIdentity)?,
            ) {
                return Err(PersistenceFailure::DecodeFailure(
                    "duplicate event Identity".to_owned(),
                ));
            }
            let generation = event.generation_identity().to_owned();
            if current_generation.as_deref() != Some(&generation) {
                if let Some(previous) = current_generation.replace(generation.clone()) {
                    closed_generations.insert(previous);
                }
                if closed_generations.contains(&generation) {
                    return Err(PersistenceFailure::DecodeFailure(
                        "event source generation reappeared after another generation".to_owned(),
                    ));
                }
            }
            let previous = generation_max.insert(generation, event.cursor());
            if previous.is_some_and(|cursor| cursor >= event.cursor()) {
                return Err(PersistenceFailure::DecodeFailure(
                    "event cursors must increase within a generation".to_owned(),
                ));
            }
        }
        if let Some(journal) = &self.journal {
            journal.validate()?;
            let mut transaction_blocks = self.repo_blocks.clone();
            transaction_blocks.extend(journal.blocks.clone());
            validate_head(&journal.did, &journal.new_head, &transaction_blocks)?;
            verify_durable_repository_event(&journal.event, &transaction_blocks)?;
            let current_head = self.repo_heads.get(&journal.did);
            let old_matches = current_head == journal.old_head.as_ref();
            let new_matches = current_head == Some(&journal.new_head);
            let journal_event_identity = journal
                .event
                .identity()
                .map_err(PersistenceFailure::EventIdentity)?;
            let event_present = find_event(&self.events, &journal_event_identity)?.is_some();
            let stage_matches = match journal.stage {
                JournalStage::Prepared => old_matches && !event_present,
                JournalStage::Published => new_matches && !event_present,
                JournalStage::EventAppended => new_matches && event_present,
            };
            if !stage_matches {
                return Err(PersistenceFailure::InconsistentJournal(
                    "journal stage differs from published head or event".to_owned(),
                ));
            }
            let roots = self.repository_retention.get(&journal.did).ok_or_else(|| {
                PersistenceFailure::InconsistentJournal(
                    "prepared transaction retention is absent".to_owned(),
                )
            })?;
            let owner = crate::retention::RetentionOwner::PreparedRepositoryTransaction(
                journal.identity.clone(),
            );
            if !roots.owners().any(|candidate| candidate == &owner)
                || journal.blocks.keys().any(|cid| !roots.retained_block(cid))
                || journal.blobs.keys().any(|cid| !roots.retained_blob(cid))
            {
                return Err(PersistenceFailure::InconsistentJournal(
                    "prepared transaction retention is incomplete".to_owned(),
                ));
            }
        }
        if let Some(journal) = &self.account_journal {
            journal.validate()?;
            let account_published = self.accounts.get(journal.did()).map(Vec::as_slice)
                == Some(journal.account_bytes());
            let mut event_published = true;
            for journal_event in journal.events() {
                let journal_event_identity = journal_event
                    .identity()
                    .map_err(PersistenceFailure::EventIdentity)?;
                if find_event(&self.events, &journal_event_identity)?.is_none() {
                    event_published = false;
                    break;
                }
            }
            let valid_stage = match journal.stage() {
                AccountJournalStage::Prepared => {
                    let current_sessions =
                        session_inventory_for_did(&self.sessions, journal.did())?;
                    let expected_sessions = journal
                        .revoked_sessions()
                        .map(|(key, bytes)| (key.to_owned(), bytes.to_vec()))
                        .collect::<BTreeMap<_, _>>();
                    let sessions_match = if journal.deletion_token_identity().is_some() {
                        current_sessions == expected_sessions
                    } else {
                        expected_sessions.is_empty()
                    };
                    !account_published
                        && !event_published
                        && sessions_match
                        && journal.deletion_token_identity().is_none_or(|identity| {
                            self.account_deletion_tokens
                                .get(journal.did())
                                .is_some_and(|token| token.token_identity == identity)
                        })
                }
                AccountJournalStage::Published => {
                    let current_sessions =
                        session_inventory_for_did(&self.sessions, journal.did())?;
                    let sessions_match = if journal.deletion_token_identity().is_some() {
                        current_sessions.is_empty()
                            && journal
                                .revoked_sessions()
                                .all(|(key, _)| !self.sessions.contains_key(key))
                    } else {
                        journal.revoked_sessions().next().is_none()
                    };
                    account_published
                        && event_published
                        && sessions_match
                        && journal.deletion_token_identity().is_none_or(|_| {
                            !self.account_deletion_tokens.contains_key(journal.did())
                        })
                }
            };
            if !valid_stage {
                return Err(PersistenceFailure::InconsistentJournal(
                    "account journal stage differs from account or event".to_owned(),
                ));
            }
        }
        let mut latest_account_transition =
            BTreeMap::<String, &crate::account::AccountTransitionReceipt>::new();
        for (identity, receipt) in &self.account_transition_receipts {
            receipt
                .validate()
                .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
            if identity != receipt.request_identity() {
                return Err(PersistenceFailure::DecodeFailure(
                    "account transition receipt Identity differs".to_owned(),
                ));
            }
            let event_identity = receipt.publication_event_identity().ok_or_else(|| {
                PersistenceFailure::DecodeFailure(
                    "account transition publication is absent".to_owned(),
                )
            })?;
            let event = find_event(&self.events, event_identity)?.ok_or_else(|| {
                PersistenceFailure::DecodeFailure("account transition event is absent".to_owned())
            })?;
            receipt
                .verify_publication(event)
                .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
            let did = receipt.availability().receipt().did().to_owned();
            if matches!(
                receipt.action(),
                crate::account::AccountTransitionAction::Delete { .. }
            ) && !session_inventory_for_did(&self.sessions, &did)?.is_empty()
            {
                return Err(PersistenceFailure::DecodeFailure(
                    "deleted account retains an active session".to_owned(),
                ));
            }
            let replace = latest_account_transition.get(&did).is_none_or(|current| {
                current.availability().receipt().observation_revision()
                    < receipt.availability().receipt().observation_revision()
            });
            if replace {
                latest_account_transition.insert(did, receipt);
            }
        }
        for (did, receipt) in latest_account_transition {
            if self.accounts.get(&did).map(Vec::as_slice) != receipt.publication_account_bytes()
                || (self.did_document_receipts.get(&did).map(Vec::as_slice)
                    != receipt.publication_authority_receipt()
                    && !authority_follows_identity_update(
                        &self.events,
                        &did,
                        receipt.publication_authority_receipt(),
                        self.did_document_receipts.get(&did).map(Vec::as_slice),
                        receipt.publication_event_identity(),
                    )?)
            {
                return Err(PersistenceFailure::DecodeFailure(
                    "latest account transition differs from published account or authority"
                        .to_owned(),
                ));
            }
        }
        for (did, token) in self
            .account_deletion_tokens
            .iter()
            .chain(self.plc_operation_tokens.iter())
        {
            token
                .validate()
                .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
            if did != &token.did {
                return Err(PersistenceFailure::DecodeFailure(
                    "email token DID differs".to_owned(),
                ));
            }
        }
        for (identity, receipt) in &self.activation_event_receipts {
            if identity != receipt.transition_request_identity()
                || receipt.identity() != receipt.compute_identity()?
            {
                return Err(PersistenceFailure::DecodeFailure(
                    "activation event receipt Identity differs".to_owned(),
                ));
            }
            let transition = self
                .account_transition_receipts
                .get(identity)
                .ok_or_else(|| {
                    PersistenceFailure::DecodeFailure(
                        "activation transition receipt is absent".to_owned(),
                    )
                })?;
            let authority = transition.publication_authority_receipt().ok_or_else(|| {
                PersistenceFailure::DecodeFailure(
                    "activation authority receipt is absent".to_owned(),
                )
            })?;
            let events = receipt
                .event_identities
                .iter()
                .map(|event_identity| {
                    find_event(&self.events, event_identity)?
                        .cloned()
                        .ok_or_else(|| {
                            PersistenceFailure::DecodeFailure(
                                "activation event is absent".to_owned(),
                            )
                        })
                })
                .collect::<Result<Vec<_>, _>>()?;
            if receipt != &ActivationEventReceipt::verify(transition, authority, &events)? {
                return Err(PersistenceFailure::DecodeFailure(
                    "activation event receipt binding differs".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

fn verify_durable_repository_event(
    event: &DurableEvent,
    blocks: &BTreeMap<String, StoredBlock>,
) -> Result<(), PersistenceFailure> {
    let repository_receipt = event.repository_receipt().ok_or_else(|| {
        PersistenceFailure::InconsistentJournal(
            "repository event proof has a different subject kind".to_owned(),
        )
    })?;
    let commit_cid = Cid::new(repository_receipt.subject_identity()).map_err(|_| {
        PersistenceFailure::DecodeFailure(
            "repository event receipt commit CID is invalid".to_owned(),
        )
    })?;
    let view = PersistentBlockView { blocks };
    let commit_bytes = view
        .read_block(&commit_cid)
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?
        .ok_or_else(|| {
            PersistenceFailure::DecodeFailure(
                "repository event receipt commit is absent".to_owned(),
            )
        })?;
    let commit = CommitData::decode(&commit_bytes).map_err(|error| {
        PersistenceFailure::DecodeFailure(format!("repository event commit decode failed: {error}"))
    })?;
    let (receipt, witness) = neco_atproto_sync::verify_repository_event(
        &view,
        event.event_identity(),
        &commit_cid,
        commit.prev(),
        event.payload(),
    )
    .map_err(|error| {
        PersistenceFailure::DecodeFailure(format!("repository event verification failed: {error}"))
    })?;
    if &receipt != repository_receipt || &witness != event.event_witness() {
        return Err(PersistenceFailure::DecodeFailure(
            "repository event receipt or Witness differs from verification result".to_owned(),
        ));
    }
    let expected_ops = crate::repo_ops::derive_repository_ops(&view, commit.prev(), &commit)
        .map_err(PersistenceFailure::DecodeFailure)?;
    if event.repository_ops()? != expected_ops {
        return Err(PersistenceFailure::DecodeFailure(
            "repository event operations differ from the commit graph".to_owned(),
        ));
    }
    Ok(())
}

impl RepoTransactionJournal {
    pub fn validate(&self) -> Result<(), PersistenceFailure> {
        if self.did != self.new_head.did {
            return Err(PersistenceFailure::InconsistentJournal(
                "journal DID differs from new head".to_owned(),
            ));
        }
        for (cid, block) in &self.blocks {
            validate_block(cid, block)?;
        }
        for (cid, bytes) in &self.blobs {
            validate_raw(cid, bytes)?;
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
        let commit_block = self.blocks.get(&self.new_head.commit_cid).ok_or_else(|| {
            PersistenceFailure::InconsistentJournal(
                "new commit block is absent from journal".to_owned(),
            )
        })?;
        let commit = CommitData::decode(&commit_block.bytes).map_err(|error| {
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

#[derive(Debug, Clone)]
pub struct PersistentStateStore {
    directory: PathBuf,
    state: PdsPersistentState,
}

impl PersistentStateStore {
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, PersistenceFailure> {
        let directory = directory.as_ref().to_path_buf();
        fs::create_dir_all(&directory).map_err(io_failure)?;
        reject_symlink(&directory)?;
        let state_path = directory.join("pds-state.json");
        let (mut state, migrated) = if state_path.exists() {
            let metadata = fs::symlink_metadata(&state_path).map_err(io_failure)?;
            if metadata.file_type().is_symlink() {
                return Err(PersistenceFailure::Io(
                    "state path must not be a symbolic link".to_owned(),
                ));
            }
            if metadata.len() > MAX_STATE_BYTES {
                return Err(PersistenceFailure::LimitExceeded("state file"));
            }
            let bytes = fs::read(&state_path).map_err(io_failure)?;
            decode_and_migrate_state(&bytes)?
        } else {
            (PdsPersistentState::default(), false)
        };
        let initialized_generation = state.event_generation_identity.is_empty();
        if initialized_generation {
            state.event_generation_identity = match state.events.first() {
                Some(event) => event.generation_identity().to_owned(),
                None => new_event_generation_identity(&directory)?,
            };
        }
        state.validate()?;
        let mut store = Self { directory, state };
        if migrated || initialized_generation {
            store.persist()?;
        }
        store.recover()?;
        Ok(store)
    }

    pub fn state(&self) -> &PdsPersistentState {
        &self.state
    }

    pub fn state_mut(&mut self) -> &mut PdsPersistentState {
        &mut self.state
    }

    pub fn replace(&mut self, mut state: PdsPersistentState) -> Result<(), PersistenceFailure> {
        state.event_generation_identity = self.state.event_generation_identity.clone();
        state.validate()?;
        let previous = std::mem::replace(&mut self.state, state);
        if let Err(error) = self.persist() {
            self.state = previous;
            return Err(error);
        }
        Ok(())
    }

    pub fn persist(&self) -> Result<(), PersistenceFailure> {
        self.state.validate()?;
        let bytes = serde_json::to_vec(&self.state)
            .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(PersistenceFailure::LimitExceeded("state file"));
        }
        atomic_write(&self.directory, "pds-state.json", &bytes)
    }

    pub fn recover(&mut self) -> Result<(), PersistenceFailure> {
        let mut changed = false;
        if let Some(journal) = self.state.journal.clone() {
            journal.validate()?;
            for (cid, block) in &journal.blocks {
                self.state.repo_blocks.insert(cid.clone(), block.clone());
            }
            for (cid, bytes) in &journal.blobs {
                self.state.blobs.insert(cid.clone(), bytes.clone());
            }
            for (recipient_did, values) in &journal.notifications {
                self.state
                    .notifications
                    .entry(recipient_did.clone())
                    .or_default()
                    .extend(values.clone());
            }
            self.state
                .repo_heads
                .insert(journal.did.clone(), journal.new_head.clone());
            let mut completion_journal = journal.clone();
            completion_journal.stage = JournalStage::EventAppended;
            let journal_event_identity = journal
                .event
                .identity()
                .map_err(PersistenceFailure::EventIdentity)?;
            if find_event(&self.state.events, &journal_event_identity)?.is_none() {
                self.state.events.push(journal.event.clone());
            }
            if !self
                .state
                .repository_retention
                .entry(journal.did.clone())
                .or_default()
                .complete_repository_transaction(&completion_journal)
                .map_err(PersistenceFailure::EventIdentity)?
            {
                return Err(PersistenceFailure::InconsistentJournal(
                    "repository recovery completion observation is inconsistent".to_owned(),
                ));
            }
            self.state.journal = None;
            changed = true;
        }
        if let Some(journal) = self.state.account_journal.clone() {
            journal.validate()?;
            self.state
                .accounts
                .insert(journal.did().to_owned(), journal.account_bytes().to_vec());
            self.state.did_document_receipts.insert(
                journal.did().to_owned(),
                journal.authority_receipt().to_vec(),
            );
            for event in journal.events() {
                let event_identity = event
                    .identity()
                    .map_err(PersistenceFailure::EventIdentity)?;
                if find_event(&self.state.events, &event_identity)?.is_none() {
                    self.state.events.push(event.clone());
                }
            }
            self.state.account_transition_receipts.insert(
                journal.receipt().request_identity().to_owned(),
                journal.receipt().clone(),
            );
            for (session_key, _) in journal.revoked_sessions() {
                self.state.sessions.remove(session_key);
            }
            if journal.deletion_token_identity().is_some() {
                self.state.account_deletion_tokens.remove(journal.did());
            }
            if let Some(receipt) = journal.activation_receipt() {
                self.state.activation_event_receipts.insert(
                    receipt.transition_request_identity().to_owned(),
                    receipt.clone(),
                );
            }
            self.state.account_journal = None;
            changed = true;
        }
        if changed {
            self.persist()?;
        }
        Ok(())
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

fn decode_and_migrate_state(
    bytes: &[u8],
) -> Result<(PdsPersistentState, bool), PersistenceFailure> {
    let mut value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
    let version = value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| PersistenceFailure::DecodeFailure("schema version is absent".to_owned()))?;
    let mut migrated = match version {
        1 => {
            if value
                .get("accounts")
                .and_then(serde_json::Value::as_object)
                .is_some_and(|accounts| !accounts.is_empty())
            {
                return Err(PersistenceFailure::LegacyAuthorityMigrationRequired);
            }
            let object = value.as_object_mut().ok_or_else(|| {
                PersistenceFailure::DecodeFailure("persistent state is not an object".to_owned())
            })?;
            object.insert(
                "schema_version".to_owned(),
                serde_json::Value::Number(PDS_SCHEMA_VERSION.into()),
            );
            object.insert(
                "pending_plc_geneses".to_owned(),
                serde_json::Value::Object(serde_json::Map::new()),
            );
            true
        }
        2 => return Err(PersistenceFailure::AccountAvailabilityMigrationRequired),
        4 => {
            let object = value.as_object_mut().ok_or_else(|| {
                PersistenceFailure::DecodeFailure("persistent state is not an object".to_owned())
            })?;
            object.insert(
                "schema_version".to_owned(),
                serde_json::Value::Number(PDS_SCHEMA_VERSION.into()),
            );
            object.insert(
                "notifications".to_owned(),
                serde_json::Value::Object(serde_json::Map::new()),
            );
            true
        }
        value if value == u64::from(PDS_SCHEMA_VERSION) => false,
        value => {
            return Err(PersistenceFailure::UnsupportedSchemaVersion(
                u32::try_from(value).unwrap_or(u32::MAX),
            ))
        }
    };
    let mut state: PdsPersistentState = serde_json::from_value(value)
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
    migrated |= restore_missing_repository_event_ops(&mut state)?;
    Ok((state, migrated))
}

pub fn migrate_v2_account_availability(
    directory: impl AsRef<Path>,
) -> Result<(), PersistenceFailure> {
    let directory = directory.as_ref();
    reject_symlink(directory)?;
    let state_path = directory.join("pds-state.json");
    let metadata = fs::symlink_metadata(&state_path).map_err(io_failure)?;
    if metadata.file_type().is_symlink() {
        return Err(PersistenceFailure::Io(
            "state path must not be a symbolic link".to_owned(),
        ));
    }
    if metadata.len() > MAX_STATE_BYTES {
        return Err(PersistenceFailure::LimitExceeded("state file"));
    }
    let bytes = fs::read(&state_path).map_err(io_failure)?;
    let mut value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
    if value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        != Some(2)
    {
        return Err(PersistenceFailure::UnsupportedSchemaVersion(
            value
                .get("schema_version")
                .and_then(serde_json::Value::as_u64)
                .and_then(|version| u32::try_from(version).ok())
                .unwrap_or(u32::MAX),
        ));
    }
    migrate_v2_accounts(&mut value)?;
    value
        .as_object_mut()
        .ok_or_else(|| {
            PersistenceFailure::DecodeFailure("persistent state is not an object".to_owned())
        })?
        .insert(
            "schema_version".to_owned(),
            serde_json::Value::Number(PDS_SCHEMA_VERSION.into()),
        );
    let mut state: PdsPersistentState = serde_json::from_value(value)
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
    if state.event_generation_identity.is_empty() {
        state.event_generation_identity = match state.events.first() {
            Some(event) => event.generation_identity().to_owned(),
            None => new_event_generation_identity(directory)?,
        };
    }
    restore_missing_repository_event_ops(&mut state)?;
    state.validate()?;
    let output = serde_json::to_vec(&state)
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
    atomic_write(directory, "pds-state.json", &output)
}

fn restore_missing_repository_event_ops(
    state: &mut PdsPersistentState,
) -> Result<bool, PersistenceFailure> {
    let mut changed = false;
    let block_view = PersistentBlockView {
        blocks: &state.repo_blocks,
    };
    for event in &mut state.events {
        changed |= restore_event_ops(event, &block_view)?;
    }
    if let Some(journal) = &mut state.journal {
        let mut blocks = state.repo_blocks.clone();
        blocks.extend(journal.blocks.clone());
        changed |= restore_event_ops(&mut journal.event, &PersistentBlockView { blocks: &blocks })?;
    }
    Ok(changed)
}

fn restore_event_ops<S: BlockStore>(
    event: &mut DurableEvent,
    store: &S,
) -> Result<bool, PersistenceFailure> {
    let Some(receipt) = event.repository_receipt() else {
        return Ok(false);
    };
    if !event.ops.is_empty() {
        return Ok(false);
    }
    let commit_cid = Cid::new(receipt.subject_identity()).map_err(|_| {
        PersistenceFailure::DecodeFailure(
            "repository event receipt commit CID is invalid".to_owned(),
        )
    })?;
    let commit_bytes = store
        .read_block(&commit_cid)
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?
        .ok_or_else(|| {
            PersistenceFailure::DecodeFailure("repository event commit is absent".to_owned())
        })?;
    let commit = CommitData::decode(&commit_bytes).map_err(|error| {
        PersistenceFailure::DecodeFailure(format!("repository event commit decode failed: {error}"))
    })?;
    let expected = crate::repo_ops::derive_repository_ops(store, commit.prev(), &commit)
        .map_err(PersistenceFailure::DecodeFailure)?;
    if expected.is_empty() {
        return Ok(false);
    }
    event.ops = expected.into_iter().map(Into::into).collect();
    event.binding_identity = event.compute_binding_identity()?;
    Ok(true)
}

fn migrate_v2_accounts(value: &mut serde_json::Value) -> Result<(), PersistenceFailure> {
    if let Some(events) = value
        .get_mut("events")
        .and_then(serde_json::Value::as_array_mut)
    {
        for event in events {
            migrate_v2_event_proof(event)?;
        }
    }
    if let Some(event) = value
        .get_mut("journal")
        .and_then(serde_json::Value::as_object_mut)
        .and_then(|journal| journal.get_mut("event"))
    {
        migrate_v2_event_proof(event)?;
    }
    let accounts = value
        .get_mut("accounts")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| PersistenceFailure::DecodeFailure("accounts are absent".to_owned()))?;
    for bytes_value in accounts.values_mut() {
        let bytes: Vec<u8> = serde_json::from_value(bytes_value.clone())
            .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
        let mut account: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
        let object = account.as_object_mut().ok_or_else(|| {
            PersistenceFailure::DecodeFailure("account is not an object".to_owned())
        })?;
        let did = object
            .get("did")
            .and_then(serde_json::Value::as_str)
            .and_then(|value| neco_atproto_core::Did::new(value).ok())
            .ok_or_else(|| {
                PersistenceFailure::DecodeFailure("account DID is invalid".to_owned())
            })?;
        let active = object
            .remove("active")
            .and_then(|value| value.as_bool())
            .ok_or_else(|| {
                PersistenceFailure::DecodeFailure("account active is absent".to_owned())
            })?;
        let status = object
            .remove("status")
            .and_then(|value| value.as_str().map(str::to_owned));
        let revision = object
            .remove("accountObservationRevision")
            .and_then(|value| value.as_u64())
            .ok_or_else(|| {
                PersistenceFailure::DecodeFailure(
                    "account observation revision is absent".to_owned(),
                )
            })?;
        let endpoint = object
            .remove("pdsEndpoint")
            .and_then(|value| value.as_str().map(str::to_owned))
            .unwrap_or_else(|| "pds:v2-authority-migration".to_owned());
        let availability = crate::account::AccountAvailability::from_wire(
            &did,
            endpoint,
            active,
            status.as_deref(),
            revision,
        )
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
        object.insert(
            "availability".to_owned(),
            serde_json::to_value(availability)
                .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?,
        );
        *bytes_value = serde_json::to_value(
            serde_json::to_vec(&account)
                .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?,
        )
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
    }
    Ok(())
}

fn migrate_v2_event_proof(event: &mut serde_json::Value) -> Result<(), PersistenceFailure> {
    let object = event.as_object_mut().ok_or_else(|| {
        PersistenceFailure::DecodeFailure("durable event is not an object".to_owned())
    })?;
    if let Some(receipt) = object.remove("repository_receipt") {
        object.insert(
            "proof".to_owned(),
            serde_json::json!({ "Repository": receipt }),
        );
    }
    Ok(())
}

fn validate_block(cid: &str, block: &StoredBlock) -> Result<(), PersistenceFailure> {
    if block.bytes.len() > MAX_BLOCK_BYTES {
        return Err(PersistenceFailure::LimitExceeded("repository block"));
    }
    let codec = match block.codec {
        StoredBlockCodec::DagCbor => neco_cid::Codec::DagCbor,
        StoredBlockCodec::Raw => neco_cid::Codec::Raw,
    };
    let computed = cid_multibase(codec, &block.bytes).map_err(PersistenceFailure::Hash)?;
    if computed != cid {
        return Err(PersistenceFailure::CidMismatch(cid.to_owned()));
    }
    Ok(())
}

fn validate_account(did: &str, bytes: &[u8]) -> Result<(), PersistenceFailure> {
    let value = crate::contracts::parse_exact_json_bytes(bytes)
        .map_err(|error| PersistenceFailure::DecodeFailure(format!("account: {error:?}")))?;
    let stored_did = value
        .get("did")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .ok_or_else(|| PersistenceFailure::DecodeFailure("account DID is absent".to_owned()))?;
    if stored_did != did || neco_atproto_core::Did::new(stored_did).is_err() {
        return Err(PersistenceFailure::DecodeFailure(
            "account DID is inconsistent".to_owned(),
        ));
    }
    let handle = value
        .get("handle")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .ok_or_else(|| PersistenceFailure::DecodeFailure("account handle is absent".to_owned()))?;
    if neco_atproto_core::Handle::new(handle).is_err() {
        return Err(PersistenceFailure::DecodeFailure(
            "account handle is invalid".to_owned(),
        ));
    }
    if value
        .get("passwordHash")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .is_none()
    {
        return Err(PersistenceFailure::DecodeFailure(
            "account password hash is absent".to_owned(),
        ));
    }
    let serde_value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
    let availability: crate::account::AccountAvailability =
        serde_json::from_value(serde_value.get("availability").cloned().ok_or_else(|| {
            PersistenceFailure::DecodeFailure("account availability is absent".to_owned())
        })?)
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
    availability
        .validate()
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
    if availability.receipt().did() != did {
        return Err(PersistenceFailure::DecodeFailure(
            "account observation DID is inconsistent".to_owned(),
        ));
    }
    Ok(())
}

fn validate_account_authority_receipt(
    did: &str,
    account_bytes: &[u8],
    receipt_bytes: &[u8],
) -> Result<(), PersistenceFailure> {
    let account = crate::signing::PersistentRepositoryAuthorityPort::decode_account(account_bytes)
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
    let receipt: serde_json::Value = serde_json::from_slice(receipt_bytes)
        .map_err(|error| PersistenceFailure::DecodeFailure(error.to_string()))?;
    let required_text = |name: &str| {
        receipt
            .get(name)
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                PersistenceFailure::DecodeFailure(format!(
                    "account authority receipt {name} is absent"
                ))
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
        return Err(PersistenceFailure::DecodeFailure(
            "account authority receipt differs from account state".to_owned(),
        ));
    }
    Ok(())
}

fn validate_session(bytes: &[u8]) -> Result<(), PersistenceFailure> {
    let value = crate::contracts::parse_exact_json_bytes(bytes)
        .map_err(|error| PersistenceFailure::DecodeFailure(format!("session: {error:?}")))?;
    let did = value
        .get("did")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .ok_or_else(|| PersistenceFailure::DecodeFailure("session DID is absent".to_owned()))?;
    if neco_atproto_core::Did::new(did).is_err() {
        return Err(PersistenceFailure::DecodeFailure(
            "session DID is invalid".to_owned(),
        ));
    }
    if value
        .get("pairedTokenHash")
        .and_then(necoherence::exact_json::JsonValue::as_str)
        .is_none()
    {
        return Err(PersistenceFailure::DecodeFailure(
            "paired session hash is absent".to_owned(),
        ));
    }
    Ok(())
}

fn session_inventory_for_did(
    sessions: &BTreeMap<String, Vec<u8>>,
    did: &str,
) -> Result<BTreeMap<String, Vec<u8>>, PersistenceFailure> {
    let mut inventory = BTreeMap::new();
    for (key, bytes) in sessions {
        validate_session(bytes)?;
        let value = crate::contracts::parse_exact_json_bytes(bytes)
            .map_err(|error| PersistenceFailure::DecodeFailure(format!("session: {error:?}")))?;
        if value
            .get("did")
            .and_then(necoherence::exact_json::JsonValue::as_str)
            == Some(did)
        {
            inventory.insert(key.clone(), bytes.clone());
        }
    }
    Ok(inventory)
}

fn validate_raw(cid: &str, bytes: &[u8]) -> Result<(), PersistenceFailure> {
    validate_block(
        cid,
        &StoredBlock {
            codec: StoredBlockCodec::Raw,
            bytes: bytes.to_vec(),
        },
    )
}

fn validate_head(
    did: &str,
    head: &RepoHead,
    blocks: &BTreeMap<String, StoredBlock>,
) -> Result<(), PersistenceFailure> {
    if head.did != did {
        return Err(PersistenceFailure::InconsistentHead(
            "head DID differs from key".to_owned(),
        ));
    }
    let commit_cid = Cid::new(&head.commit_cid)
        .map_err(|_| PersistenceFailure::InconsistentHead("commit CID is invalid".to_owned()))?;
    let store = PersistentBlockView { blocks };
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
    neco_atproto_repo::verify_mst_integrity(&store, &DagCborMstDecoder, commit.data()).map_err(
        |error| PersistenceFailure::InconsistentHead(format!("MST verification failed: {error}")),
    )?;
    let mut reachable = std::collections::BTreeSet::new();
    let mut paths = BTreeMap::new();
    reachable.insert(head.commit_cid.clone());
    collect_mst_closure(&store, commit.data(), &mut reachable, &mut paths)?;
    let declared = head
        .reachable_blocks
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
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
    validate_head(&head.did, &head, &blocks)?;
    Ok((head, blocks))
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

struct PersistentBlockView<'a> {
    blocks: &'a BTreeMap<String, StoredBlock>,
}

impl BlockStore for PersistentBlockView<'_> {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        Ok(self
            .blocks
            .get(cid.as_str())
            .map(|block| block.bytes.clone()))
    }

    fn write_block(&mut self, _cid: Cid, _data: Vec<u8>) -> Result<(), BlockStoreError> {
        Err(BlockStoreError::Io(
            "persistent block view is read-only".to_owned(),
        ))
    }
}

fn collect_mst_closure(
    store: &PersistentBlockView<'_>,
    cid: &Cid,
    reachable: &mut std::collections::BTreeSet<String>,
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

pub(crate) fn atomic_write(
    directory: &Path,
    file_name: &str,
    bytes: &[u8],
) -> Result<(), PersistenceFailure> {
    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);
    let temp_path = directory.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    let final_path = directory.join(file_name);
    let result = (|| {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp_path)
            .map_err(io_failure)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(io_failure)?;
        }
        file.write_all(bytes).map_err(io_failure)?;
        file.sync_all().map_err(io_failure)?;
        fs::rename(&temp_path, &final_path).map_err(io_failure)?;
        File::open(directory)
            .and_then(|dir| dir.sync_all())
            .map_err(io_failure)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp_path);
    }
    result
}

fn reject_symlink(path: &Path) -> Result<(), PersistenceFailure> {
    let metadata = fs::symlink_metadata(path).map_err(io_failure)?;
    if metadata.file_type().is_symlink() {
        return Err(PersistenceFailure::Io(
            "storage directory must not be a symbolic link".to_owned(),
        ));
    }
    Ok(())
}

fn io_failure(error: std::io::Error) -> PersistenceFailure {
    PersistenceFailure::Io(error.to_string())
}

#[cfg(test)]
mod account_schema_tests {
    use super::*;

    #[test]
    fn version_two_migration_normalizes_every_account_status_into_current_schema() {
        let statuses = [
            None,
            Some("takendown"),
            Some("suspended"),
            Some("deleted"),
            Some("deactivated"),
            Some("desynchronized"),
            Some("throttled"),
            Some("future-status"),
        ];
        for (active_index, active) in [false, true].into_iter().enumerate() {
            for (status_index, status) in statuses.into_iter().enumerate() {
                let did = format!("did:plc:migration{active_index}{status_index}");
                let mut state = PdsPersistentState {
                    schema_version: 2,
                    ..PdsPersistentState::default()
                };
                state.accounts.insert(
                    did.clone(),
                    serde_json::to_vec(&serde_json::json!({
                        "did": did,
                        "handle": format!("migration{active_index}{status_index}.test"),
                        "passwordHash": "hash",
                        "hosted": true,
                        "active": active,
                        "status": status,
                        "accountObservationRevision": 4,
                        "pdsEndpoint": "https://pds.example",
                        "lifecycle": if active { "EmbeddedPdsActive" } else { "EmbeddedPdsInactive" },
                        "lifecycleRevision": 2,
                    }))
                    .expect("account"),
                );
                let bytes = serde_json::to_vec(&state).expect("v2 state");
                assert_eq!(
                    decode_and_migrate_state(&bytes),
                    Err(PersistenceFailure::AccountAvailabilityMigrationRequired)
                );
                let directory = tempfile::tempdir().expect("migration directory");
                atomic_write(directory.path(), "pds-state.json", &bytes).expect("v2 state file");
                migrate_v2_account_availability(directory.path()).expect("dedicated migration");
                let migrated =
                    PersistentStateStore::open(directory.path()).expect("migrated state");
                let migrated = migrated.state();
                assert_eq!(migrated.schema_version, PDS_SCHEMA_VERSION);
                let account = migrated.accounts.get(&did).expect("account");
                let value: serde_json::Value = serde_json::from_slice(account).expect("json");
                assert!(value.get("availability").is_some());
                assert!(value.get("active").is_none());
                assert!(value.get("status").is_none());
                assert!(value.get("accountObservationRevision").is_none());
            }
        }
    }
}
