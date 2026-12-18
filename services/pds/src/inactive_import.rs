use std::collections::{BTreeMap, BTreeSet};

use neco_atproto_core::{Cid, Did, Nsid, RecordKey};
use neco_atproto_repo::blockstore::BlockStore;
use neco_atproto_repo::mst::MstNodeDecoder;
use neco_atproto_repo::{
    import_repo_reader_bounded, CommitData, DagCborMstDecoder, ImportRepoLimits,
};
use neco_cbor::CborValue;
use necoherence::exact_json::JsonValue;
use serde::{Deserialize, Serialize};

use crate::account::{authorize_repository_import, AccountAvailability};
use crate::content_hash::{sha256_hex, ContentHashFailure};
use crate::core::PdsCore;
use crate::persistent_state::{StoredBlock, StoredBlockCodec};
use crate::signing::CommitDidAuthorityReceipt;
use crate::storage_ports::{
    BlobRead, TABLE_ACCOUNTS, TABLE_INACTIVE_IMPORT_CANDIDATES, TABLE_MISSING_BLOB_SNAPSHOTS,
};

pub const MAX_IMPORT_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_IMPORT_BLOCKS: usize = 200_000;
pub const MAX_IMPORT_BLOCK_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_IMPORT_MST_DEPTH: usize = 128;

#[derive(Debug)]
pub enum InactiveImportFailure {
    PersistentStoreRequired,
    AccountMissing,
    AccountInvalid {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    AccountNotInactive,
    AuthorizationDenied {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    CarInvalid {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    ImportLimitExceeded {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    DidMismatch {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    SignatureInvalid {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    RevisionOlder,
    MstInvalid {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    RecordMissing {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    RecordCidMismatch {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    RecordPathInvalid {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    RecordDagCborInvalid {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    CandidateMissing,
    BlobNotReferenced,
    BlobCidMismatch {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    CursorInvalid {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    LimitInvalid,
    Persistence {
        detail: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    Hash(ContentHashFailure),
}

impl InactiveImportFailure {
    fn boxed<E: std::error::Error + Send + Sync + 'static>(
        source: E,
    ) -> Option<Box<dyn std::error::Error + Send + Sync + 'static>> {
        Some(Box::new(source))
    }

    fn account_invalid() -> Self {
        Self::AccountInvalid { source: None }
    }

    fn account_invalid_with_source(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::AccountInvalid {
            source: Self::boxed(source),
        }
    }

    fn authorization_denied_with_source(
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::AuthorizationDenied {
            source: Self::boxed(source),
        }
    }

    fn car_invalid() -> Self {
        Self::CarInvalid { source: None }
    }

    fn car_invalid_with_source(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::CarInvalid {
            source: Self::boxed(source),
        }
    }

    fn import_limit_exceeded_with_source(
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::ImportLimitExceeded {
            source: Self::boxed(source),
        }
    }

    fn did_mismatch() -> Self {
        Self::DidMismatch { source: None }
    }

    fn did_mismatch_with_source(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::DidMismatch {
            source: Self::boxed(source),
        }
    }

    fn signature_invalid_with_source(
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::SignatureInvalid {
            source: Self::boxed(source),
        }
    }

    fn mst_invalid() -> Self {
        Self::MstInvalid { source: None }
    }

    fn mst_invalid_with_source(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::MstInvalid {
            source: Self::boxed(source),
        }
    }

    fn record_missing() -> Self {
        Self::RecordMissing { source: None }
    }

    fn record_missing_with_source(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::RecordMissing {
            source: Self::boxed(source),
        }
    }

    fn record_cid_mismatch() -> Self {
        Self::RecordCidMismatch { source: None }
    }

    fn record_cid_mismatch_with_source(
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::RecordCidMismatch {
            source: Self::boxed(source),
        }
    }

    fn record_path_invalid() -> Self {
        Self::RecordPathInvalid { source: None }
    }

    fn record_path_invalid_with_source(
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::RecordPathInvalid {
            source: Self::boxed(source),
        }
    }

    fn record_dag_cbor_invalid() -> Self {
        Self::RecordDagCborInvalid { source: None }
    }

    fn record_dag_cbor_invalid_with_source(
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::RecordDagCborInvalid {
            source: Self::boxed(source),
        }
    }

    fn blob_cid_mismatch() -> Self {
        Self::BlobCidMismatch { source: None }
    }

    fn blob_cid_mismatch_with_source(
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::BlobCidMismatch {
            source: Self::boxed(source),
        }
    }

    fn cursor_invalid() -> Self {
        Self::CursorInvalid { source: None }
    }

    fn cursor_invalid_with_source(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self::CursorInvalid {
            source: Self::boxed(source),
        }
    }

    fn persistence(detail: impl Into<String>) -> Self {
        Self::Persistence {
            detail: detail.into(),
            source: None,
        }
    }

    fn persistence_with_source(
        detail: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Persistence {
            detail: detail.into(),
            source: Self::boxed(source),
        }
    }
}

impl core::fmt::Display for InactiveImportFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for InactiveImportFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AccountInvalid { source }
            | Self::AuthorizationDenied { source }
            | Self::CarInvalid { source }
            | Self::ImportLimitExceeded { source }
            | Self::DidMismatch { source }
            | Self::SignatureInvalid { source }
            | Self::MstInvalid { source }
            | Self::RecordMissing { source }
            | Self::RecordCidMismatch { source }
            | Self::RecordPathInvalid { source }
            | Self::RecordDagCborInvalid { source }
            | Self::BlobCidMismatch { source }
            | Self::CursorInvalid { source }
            | Self::Persistence { source, .. } => source
                .as_deref()
                .map(|err| err as &(dyn std::error::Error + 'static)),
            Self::Hash(cause) => Some(cause),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StandardBlobReference {
    cid: String,
    record_uri: String,
}

impl StandardBlobReference {
    pub fn cid(&self) -> &str {
        &self.cid
    }

    pub fn record_uri(&self) -> &str {
        &self.record_uri
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InactiveImportCandidate {
    identity: String,
    did: String,
    account_observation_identity: String,
    account_observation_revision: u64,
    root_commit_cid: String,
    revision: String,
    block_cids: BTreeSet<String>,
    records: BTreeMap<String, String>,
    standard_blob_references: BTreeSet<StandardBlobReference>,
    uploaded_blob_cids: BTreeSet<String>,
    authority_receipt: CommitDidAuthorityReceipt,
}

impl InactiveImportCandidate {
    fn compute_identity(&self) -> Result<String, InactiveImportFailure> {
        sha256_hex(
            [
                "inactive-import-candidate-v1",
                &self.did,
                &self.account_observation_identity,
                &self.account_observation_revision.to_string(),
                &self.root_commit_cid,
                &self.revision,
                self.authority_receipt.identity(),
            ]
            .join("\u{1f}")
            .as_bytes(),
        )
        .map_err(InactiveImportFailure::Hash)
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }

    pub fn root_commit_cid(&self) -> &str {
        &self.root_commit_cid
    }

    pub fn revision(&self) -> &str {
        &self.revision
    }

    pub fn records(&self) -> &BTreeMap<String, String> {
        &self.records
    }

    pub fn authority_receipt(&self) -> &CommitDidAuthorityReceipt {
        &self.authority_receipt
    }

    pub(crate) fn record_uploaded_blob(&mut self, cid: &str) {
        self.uploaded_blob_cids.insert(cid.to_owned());
    }

    pub(crate) fn validate_with_read_stores(
        &self,
        blocks: &dyn BlockStore,
        blobs: &dyn BlobRead,
    ) -> Result<(), InactiveImportFailure> {
        if self.identity != self.compute_identity()? {
            return Err(InactiveImportFailure::account_invalid());
        }
        Did::new(&self.did).map_err(InactiveImportFailure::account_invalid_with_source)?;
        if self.account_observation_identity.is_empty()
            || self.account_observation_revision == 0
            || self.authority_receipt.commit_cid() != self.root_commit_cid
            || self.authority_receipt.did() != self.did
        {
            return Err(InactiveImportFailure::account_invalid());
        }
        self.authority_receipt
            .validate_preserved()
            .map_err(InactiveImportFailure::signature_invalid_with_source)?;
        let mut store = neco_atproto_repo::blockstore::MemoryBlockStore::new();
        for cid_str in &self.block_cids {
            let cid = Cid::new(cid_str)
                .map_err(InactiveImportFailure::record_cid_mismatch_with_source)?;
            let bytes = blocks
                .read_block(&cid)
                .map_err(|err| {
                    InactiveImportFailure::persistence_with_source("candidate blocks", err)
                })?
                .ok_or_else(InactiveImportFailure::record_missing)?;
            validate_stored_cid(
                cid_str,
                &StoredBlock {
                    codec: StoredBlockCodec::DagCbor,
                    bytes: bytes.clone(),
                },
            )?;
            store.write_block(cid, bytes).map_err(|err| {
                InactiveImportFailure::persistence_with_source("candidate blocks", err)
            })?;
        }
        for cid_str in &self.uploaded_blob_cids {
            if !self
                .standard_blob_references
                .iter()
                .any(|reference| reference.cid == *cid_str)
            {
                return Err(InactiveImportFailure::BlobNotReferenced);
            }
            if !blobs.has_blob(cid_str).map_err(|err| {
                InactiveImportFailure::persistence_with_source("candidate blobs", err)
            })? {
                return Err(InactiveImportFailure::record_missing());
            }
        }
        let root_cid = Cid::new(&self.root_commit_cid)
            .map_err(InactiveImportFailure::car_invalid_with_source)?;
        let commit_bytes = store
            .read_block(&root_cid)
            .map_err(|err| InactiveImportFailure::persistence_with_source("candidate commit", err))?
            .ok_or_else(InactiveImportFailure::record_missing)?;
        let commit = decode_canonical_commit(&commit_bytes)?;
        if commit.did().as_str() != self.did || commit.rev().as_str() != self.revision {
            return Err(InactiveImportFailure::did_mismatch());
        }
        self.authority_receipt
            .verify_preserved_commit(&root_cid, &commit, &commit_bytes)
            .map_err(InactiveImportFailure::signature_invalid_with_source)?;
        verify_import_mst(&store, commit.data())?;
        let (records, mst_nodes) = collect_records_and_nodes(&store, commit.data())?;
        if records != self.records {
            return Err(InactiveImportFailure::mst_invalid());
        }
        let did = Did::new(&self.did).map_err(InactiveImportFailure::did_mismatch_with_source)?;
        if collect_standard_blobs(&did, &store, &records)? != self.standard_blob_references {
            return Err(InactiveImportFailure::record_dag_cbor_invalid());
        }
        let mut closure = mst_nodes;
        closure.insert(self.root_commit_cid.clone());
        closure.extend(records.values().cloned());
        if closure != self.block_cids {
            return Err(InactiveImportFailure::car_invalid());
        }
        Ok(())
    }

    fn all_blob_cids(&self) -> impl Iterator<Item = String> + '_ {
        self.standard_blob_references
            .iter()
            .map(|reference| reference.cid.clone())
    }

    pub fn block_cids(&self) -> impl Iterator<Item = &String> {
        self.block_cids.iter()
    }

    pub fn blob_cids(&self) -> impl Iterator<Item = String> + '_ {
        self.all_blob_cids()
    }

    pub(crate) fn inventory_identity(&self) -> Result<String, InactiveImportFailure> {
        let mut parts = vec![
            "inactive-blob-inventory-v1".to_owned(),
            self.identity.clone(),
        ];
        parts.extend(
            self.standard_blob_references
                .iter()
                .map(|reference| format!("{}\u{1f}{}", reference.cid, reference.record_uri)),
        );
        sha256_hex(parts.join("\u{1e}").as_bytes()).map_err(InactiveImportFailure::Hash)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingBlobPage {
    pub cursor: Option<String>,
    pub blobs: Vec<StandardBlobReference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingBlobInventorySnapshot {
    candidate_identity: String,
    inventory_identity: String,
    references: Vec<StandardBlobReference>,
    issued_positions: BTreeSet<StandardBlobReference>,
}

impl MissingBlobInventorySnapshot {
    fn from_candidate(candidate: &InactiveImportCandidate) -> Result<Self, InactiveImportFailure> {
        Ok(Self {
            candidate_identity: candidate.identity().to_owned(),
            inventory_identity: candidate.inventory_identity()?,
            references: candidate.standard_blob_references.iter().cloned().collect(),
            issued_positions: BTreeSet::new(),
        })
    }

    pub(crate) fn validate(
        &self,
        candidate: &InactiveImportCandidate,
    ) -> Result<(), InactiveImportFailure> {
        if self.candidate_identity != candidate.identity()
            || self.inventory_identity != candidate.inventory_identity()?
            || self.references
                != candidate
                    .standard_blob_references
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
            || self
                .issued_positions
                .iter()
                .any(|position| self.references.binary_search(position).is_err())
        {
            return Err(InactiveImportFailure::cursor_invalid());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MissingBlobCursor {
    candidate_identity: String,
    inventory_identity: String,
    last: StandardBlobReference,
}

#[cfg(test)]
pub(crate) fn import_repository(
    core: &mut PdsCore,
    did: &Did,
    car: &[u8],
) -> Result<InactiveImportCandidate, InactiveImportFailure> {
    import_repository_reader(core, did, &mut std::io::Cursor::new(car), car.len())
}

pub(crate) fn import_repository_reader<R: std::io::Read>(
    core: &mut PdsCore,
    did: &Did,
    reader: &mut R,
    content_length: usize,
) -> Result<InactiveImportCandidate, InactiveImportFailure> {
    let (availability, previous) = core
        .store
        .read(
            |view| -> Result<
                (AccountAvailability, Option<InactiveImportCandidate>),
                InactiveImportFailure,
            > {
                let availability = inactive_account_from_view(view, did)?;
                let previous = view
                    .get_kv(TABLE_INACTIVE_IMPORT_CANDIDATES, did.as_str())
                    .map_err(|error| {
                        InactiveImportFailure::persistence_with_source(
                            "load inactive import candidate",
                            error,
                        )
                    })?
                    .map(|bytes| {
                        serde_json::from_slice::<InactiveImportCandidate>(&bytes).map_err(|error| {
                            InactiveImportFailure::persistence_with_source(
                                "decode inactive import candidate",
                                error,
                            )
                        })
                    })
                    .transpose()?;
                Ok((availability, previous))
            },
        )
        .map_err(|error| {
            InactiveImportFailure::persistence_with_source("repository store", error)
        })??;
    let _grant = authorize_repository_import(&availability, did)
        .map_err(InactiveImportFailure::authorization_denied_with_source)?;
    let limits = ImportRepoLimits {
        max_total_bytes: MAX_IMPORT_BYTES,
        max_block_count: MAX_IMPORT_BLOCKS,
        max_block_bytes: MAX_IMPORT_BLOCK_BYTES,
    };
    let (store, commit, root) =
        import_repo_reader_bounded(reader, content_length, limits).map_err(map_car_failure)?;
    if commit.did() != did {
        return Err(InactiveImportFailure::did_mismatch());
    }
    let signed_commit_bytes = store
        .read_block(&root)
        .map_err(InactiveImportFailure::car_invalid_with_source)?
        .ok_or_else(InactiveImportFailure::car_invalid)?;
    if commit
        .signed_bytes()
        .map_err(InactiveImportFailure::car_invalid_with_source)?
        != signed_commit_bytes
    {
        return Err(InactiveImportFailure::car_invalid());
    }
    let authority_receipt = core
        .repository_signing
        .verify_imported_commit(&root, &commit, &signed_commit_bytes)
        .map_err(InactiveImportFailure::signature_invalid_with_source)?;
    let records = collect_records(&store, commit.data())?;
    let standard_blob_references = collect_standard_blobs(did, &store, &records)?;
    if let Some(previous) = &previous {
        if commit.rev().as_str() < previous.revision() {
            return Err(InactiveImportFailure::RevisionOlder);
        }
    }
    let mut block_cids = BTreeSet::new();
    let mut blocks = BTreeMap::new();
    for (cid, bytes) in store.iter() {
        blocks.insert(
            cid.as_str().to_owned(),
            StoredBlock {
                codec: StoredBlockCodec::DagCbor,
                bytes: bytes.to_vec(),
            },
        );
        block_cids.insert(cid.as_str().to_owned());
    }
    core.store.write_blocks(&blocks).map_err(|error| {
        InactiveImportFailure::persistence_with_source("write imported block", error)
    })?;
    let mut candidate = InactiveImportCandidate {
        identity: String::new(),
        did: did.as_str().to_owned(),
        account_observation_identity: availability.receipt().identity().to_owned(),
        account_observation_revision: availability.receipt().observation_revision(),
        root_commit_cid: root.as_str().to_owned(),
        revision: commit.rev().as_str().to_owned(),
        block_cids,
        records,
        standard_blob_references,
        uploaded_blob_cids: BTreeSet::new(),
        authority_receipt,
    };
    candidate.identity = candidate.compute_identity()?;
    let blobs_read = core.store.blobs_read().map_err(|error| {
        InactiveImportFailure::persistence_with_source("candidate blobs", error)
    })?;
    core.store
        .read(|view| {
            let read_only_blocks = view.blocks().as_read_only_store();
            candidate.validate_with_read_stores(&read_only_blocks, blobs_read.as_ref())
        })
        .map_err(|error| {
            InactiveImportFailure::persistence_with_source("validate inactive candidate", error)
        })??;

    let snapshot = MissingBlobInventorySnapshot::from_candidate(&candidate)?;
    let intent = crate::write_transaction::repository::InactiveImportCommitIntent {
        did: did.clone(),
        candidate: candidate.clone(),
        snapshot,
    };
    let outcome = core
        .store
        .transact(
            crate::write_transaction::Operation::InactiveImport,
            crate::write_transaction::TransactionTarget::Repo(did.clone()),
            |view| {
                crate::write_transaction::repository::decide_inactive_import_commit(view, &intent)
            },
        )
        .map_err(|error| {
            InactiveImportFailure::persistence_with_source("commit inactive import", error)
        })?;
    match outcome {
        crate::write_transaction::Outcome::Admit(()) => Ok(candidate),
        crate::write_transaction::Outcome::Refuse(
            crate::write_transaction::repository::InactiveImportRefusal::OwnershipReplacementFailed,
        ) => Err(InactiveImportFailure::persistence(
            "inactive candidate ownership replacement failed",
        )),
        crate::write_transaction::Outcome::Refuse(_) => Err(InactiveImportFailure::persistence(
            "inactive import unexpectedly refused",
        )),
    }
}

pub(crate) fn upload_inactive_blob(
    core: &mut PdsCore,
    did: &Did,
    bytes: &[u8],
) -> Result<Cid, InactiveImportFailure> {
    let cid = crate::core::compute_blob_cid(bytes).map_err(InactiveImportFailure::Hash)?;
    core.store
        .read(|view| -> Result<(), InactiveImportFailure> {
            let availability = inactive_account_from_view(view, did)?;
            let _grant = authorize_repository_import(&availability, did)
                .map_err(InactiveImportFailure::authorization_denied_with_source)?;
            let candidate = view
                .get_kv(TABLE_INACTIVE_IMPORT_CANDIDATES, did.as_str())
                .map_err(|error| {
                    InactiveImportFailure::persistence_with_source(
                        "load inactive import candidate",
                        error,
                    )
                })?
                .map(|raw| {
                    serde_json::from_slice::<InactiveImportCandidate>(&raw).map_err(|error| {
                        InactiveImportFailure::persistence_with_source(
                            "decode inactive import candidate",
                            error,
                        )
                    })
                })
                .transpose()?
                .ok_or(InactiveImportFailure::CandidateMissing)?;
            if !candidate
                .standard_blob_references
                .iter()
                .any(|reference| reference.cid == cid.as_str())
            {
                return Err(InactiveImportFailure::BlobNotReferenced);
            }
            Ok(())
        })
        .map_err(|error| {
            InactiveImportFailure::persistence_with_source("repository store", error)
        })??;
    validate_raw_cid(cid.as_str(), bytes)?;
    core.store
        .put_blob_file(cid.as_str(), bytes)
        .map_err(|error| InactiveImportFailure::persistence_with_source("store blob", error))?;
    let blobs_read = core.store.blobs_read().map_err(|error| {
        InactiveImportFailure::persistence_with_source("candidate blobs", error)
    })?;
    let intent = crate::write_transaction::repository::InactiveBlobRegisterIntent {
        did: did.clone(),
        cid: cid.as_str().to_owned(),
        byte_len: u64::try_from(bytes.len()).map_err(|err| {
            InactiveImportFailure::persistence_with_source("blob size exceeds u64", err)
        })?,
    };
    let outcome = core
        .store
        .transact(
            crate::write_transaction::Operation::InactiveImport,
            crate::write_transaction::TransactionTarget::Repo(did.clone()),
            |view| {
                crate::write_transaction::repository::decide_inactive_blob_registration(
                    view,
                    blobs_read.as_ref(),
                    &intent,
                )
            },
        )
        .map_err(|error| {
            InactiveImportFailure::persistence_with_source(
                "update inactive import candidate",
                error,
            )
        })?;
    match outcome {
        crate::write_transaction::Outcome::Admit(()) => Ok(cid),
        crate::write_transaction::Outcome::Refuse(
            crate::write_transaction::repository::InactiveImportRefusal::CandidateMissing,
        ) => Err(InactiveImportFailure::CandidateMissing),
        crate::write_transaction::Outcome::Refuse(
            crate::write_transaction::repository::InactiveImportRefusal::BlobNotReferenced,
        ) => Err(InactiveImportFailure::BlobNotReferenced),
        crate::write_transaction::Outcome::Refuse(_) => Err(InactiveImportFailure::persistence(
            "inactive blob upload unexpectedly refused",
        )),
    }
}

pub(crate) fn list_missing_blobs(
    core: &mut PdsCore,
    did: &Did,
    cursor: Option<&str>,
    limit: Option<usize>,
) -> Result<MissingBlobPage, InactiveImportFailure> {
    let limit = limit.unwrap_or(500);
    if !(1..=1000).contains(&limit) {
        return Err(InactiveImportFailure::LimitInvalid);
    }
    let (candidate, mut snapshot) = core
        .store
        .read(
            |view| -> Result<
                (InactiveImportCandidate, MissingBlobInventorySnapshot),
                InactiveImportFailure,
            > {
                let availability = inactive_account_from_view(view, did)?;
                let _grant = authorize_repository_import(&availability, did)
                    .map_err(InactiveImportFailure::authorization_denied_with_source)?;
                let candidate = view
                    .get_kv(TABLE_INACTIVE_IMPORT_CANDIDATES, did.as_str())
                    .map_err(|error| {
                        InactiveImportFailure::persistence_with_source(
                            "load inactive import candidate",
                            error,
                        )
                    })?
                    .map(|raw| {
                        serde_json::from_slice::<InactiveImportCandidate>(&raw).map_err(|error| {
                            InactiveImportFailure::persistence_with_source(
                                "decode inactive import candidate",
                                error,
                            )
                        })
                    })
                    .transpose()?
                    .ok_or(InactiveImportFailure::CandidateMissing)?;
                let snapshot = view
                    .get_kv(TABLE_MISSING_BLOB_SNAPSHOTS, did.as_str())
                    .map_err(|error| {
                        InactiveImportFailure::persistence_with_source(
                            "load missing blob snapshot",
                            error,
                        )
                    })?
                    .map(|raw| {
                        serde_json::from_slice::<MissingBlobInventorySnapshot>(&raw).map_err(
                            |error| {
                                InactiveImportFailure::persistence_with_source(
                                    "decode missing blob snapshot",
                                    error,
                                )
                            },
                        )
                    })
                    .transpose()?
                    .ok_or_else(InactiveImportFailure::cursor_invalid)?;
                Ok((candidate, snapshot))
            },
        )
        .map_err(|error| {
            InactiveImportFailure::persistence_with_source("repository store", error)
        })??;
    snapshot.validate(&candidate)?;
    let decoded = cursor.map(decode_blob_cursor).transpose()?;
    if decoded.as_ref().is_some_and(|cursor| {
        cursor.candidate_identity != snapshot.candidate_identity
            || cursor.inventory_identity != snapshot.inventory_identity
            || snapshot.references.binary_search(&cursor.last).is_err()
            || !snapshot.issued_positions.contains(&cursor.last)
    }) {
        return Err(InactiveImportFailure::cursor_invalid());
    }
    let after = decoded.as_ref().map(|cursor| &cursor.last);
    let mut missing = snapshot.references.iter().filter(|reference| {
        after.is_none_or(|last| *reference > last)
            && !candidate.uploaded_blob_cids.contains(&reference.cid)
    });
    let blobs = missing.by_ref().take(limit).cloned().collect::<Vec<_>>();
    let has_more = missing.next().is_some();
    let cursor = has_more
        .then(|| blobs.last())
        .flatten()
        .map(|last| {
            encode_blob_cursor(
                &snapshot.candidate_identity,
                &snapshot.inventory_identity,
                last,
            )
        })
        .transpose()?;
    if let Some(last) = blobs.last().filter(|_| cursor.is_some()) {
        snapshot.issued_positions.insert(last.clone());
        let _ = core
            .store
            .transact(
                crate::write_transaction::Operation::InactiveImport,
                crate::write_transaction::TransactionTarget::Repo(did.clone()),
                |view| {
                    crate::write_transaction::repository::decide_missing_blob_snapshot_put(
                        view, did, &snapshot,
                    )
                },
            )
            .map_err(|error| {
                InactiveImportFailure::persistence_with_source("save missing blob snapshot", error)
            })?;
    }
    Ok(MissingBlobPage { cursor, blobs })
}

pub(crate) fn missing_blob_page_json(page: MissingBlobPage) -> JsonValue {
    let mut fields = Vec::new();
    if let Some(cursor) = page.cursor {
        fields.push(("cursor".to_owned(), JsonValue::Str(cursor)));
    }
    fields.push((
        "blobs".to_owned(),
        JsonValue::Arr(
            page.blobs
                .into_iter()
                .map(|reference| {
                    JsonValue::Obj(vec![
                        ("cid".to_owned(), JsonValue::Str(reference.cid)),
                        ("recordUri".to_owned(), JsonValue::Str(reference.record_uri)),
                    ])
                })
                .collect(),
        ),
    ));
    JsonValue::Obj(fields)
}

pub(crate) fn is_inactive_account(core: &PdsCore, did: &Did) -> bool {
    matches!(
        core.store
            .read(|view| inactive_account_from_view(view, did)),
        Ok(Ok(_))
    )
}

fn inactive_account_from_view(
    view: &crate::write_transaction::TransactionView<'_>,
    did: &Did,
) -> Result<AccountAvailability, InactiveImportFailure> {
    let bytes = view
        .get_kv(TABLE_ACCOUNTS, did.as_str())
        .map_err(|error| InactiveImportFailure::persistence_with_source("load account", error))?
        .ok_or(InactiveImportFailure::AccountMissing)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(InactiveImportFailure::account_invalid_with_source)?;
    let declaration: crate::account_lifecycle::AccountDeclaration = serde_json::from_value(
        value
            .get("stateDeclaration")
            .cloned()
            .ok_or_else(InactiveImportFailure::account_invalid)?,
    )
    .map_err(InactiveImportFailure::account_invalid_with_source)?;
    let availability = crate::account_lifecycle::derive_availability(&declaration)
        .map_err(InactiveImportFailure::account_invalid_with_source)?;
    if availability.is_available() {
        return Err(InactiveImportFailure::AccountNotInactive);
    }
    Ok(availability)
}

fn collect_records(
    store: &neco_atproto_repo::blockstore::MemoryBlockStore,
    root: &Cid,
) -> Result<BTreeMap<String, String>, InactiveImportFailure> {
    collect_records_and_nodes(store, root).map(|(records, _)| records)
}

fn collect_records_and_nodes(
    store: &neco_atproto_repo::blockstore::MemoryBlockStore,
    root: &Cid,
) -> Result<(BTreeMap<String, String>, BTreeSet<String>), InactiveImportFailure> {
    let mut result = BTreeMap::new();
    let mut visited = BTreeMap::new();
    collect_mst_record_entries(store, root, 1, &mut visited, &mut result)?;
    Ok((result, visited.into_keys().collect()))
}

fn collect_mst_record_entries(
    store: &neco_atproto_repo::blockstore::MemoryBlockStore,
    node_cid: &Cid,
    depth: usize,
    visited: &mut BTreeMap<String, usize>,
    result: &mut BTreeMap<String, String>,
) -> Result<(), InactiveImportFailure> {
    if depth > MAX_IMPORT_MST_DEPTH || visited.len() >= MAX_IMPORT_BLOCKS {
        return Err(InactiveImportFailure::mst_invalid());
    }
    if let Some(previous_depth) = visited.get(node_cid.as_str()) {
        return (*previous_depth == depth)
            .then_some(())
            .ok_or_else(InactiveImportFailure::mst_invalid);
    }
    visited.insert(node_cid.as_str().to_owned(), depth);
    let node_bytes = store
        .read_block(node_cid)
        .map_err(InactiveImportFailure::mst_invalid_with_source)?
        .ok_or_else(InactiveImportFailure::mst_invalid)?;
    let node = DagCborMstDecoder
        .decode_node(&node_bytes)
        .map_err(InactiveImportFailure::mst_invalid_with_source)?;
    if let Some(left) = node.left() {
        collect_mst_record_entries(store, left, depth + 1, visited, result)?;
    }
    for entry in node.entries() {
        let path = entry.key().to_owned();
        let cid = entry.value().clone();
        validate_record_path(&path)?;
        let bytes = store
            .read_block(&cid)
            .map_err(InactiveImportFailure::record_missing_with_source)?
            .ok_or_else(InactiveImportFailure::record_missing)?;
        let parsed = neco_atproto_repo::core_cid_to_binary(&cid)
            .map_err(InactiveImportFailure::record_cid_mismatch_with_source)?;
        if computed_cid(parsed.codec(), &bytes)? != parsed {
            return Err(InactiveImportFailure::record_cid_mismatch());
        }
        validate_canonical_record(&bytes)?;
        if result.insert(path, cid.as_str().to_owned()).is_some() {
            return Err(InactiveImportFailure::mst_invalid());
        }
        if let Some(tree) = entry.tree() {
            collect_mst_record_entries(store, tree, depth + 1, visited, result)?;
        }
    }
    Ok(())
}

fn verify_import_mst(
    store: &neco_atproto_repo::blockstore::MemoryBlockStore,
    root: &Cid,
) -> Result<(), InactiveImportFailure> {
    neco_atproto_repo::verify_mst_integrity_bounded(
        store,
        &DagCborMstDecoder,
        root,
        neco_atproto_repo::MstVerifyLimits {
            max_blocks: MAX_IMPORT_BLOCKS,
            max_edges: MAX_IMPORT_BLOCKS.saturating_mul(4),
            max_depth: MAX_IMPORT_MST_DEPTH,
            max_revisits: MAX_IMPORT_BLOCKS,
            ..neco_atproto_repo::MstVerifyLimits::default()
        },
    )
    .map_err(InactiveImportFailure::mst_invalid_with_source)
}

fn decode_canonical_commit(bytes: &[u8]) -> Result<CommitData, InactiveImportFailure> {
    let commit =
        CommitData::decode(bytes).map_err(InactiveImportFailure::car_invalid_with_source)?;
    if commit
        .signed_bytes()
        .map_err(InactiveImportFailure::car_invalid_with_source)?
        != bytes
    {
        return Err(InactiveImportFailure::car_invalid());
    }
    Ok(commit)
}

fn collect_standard_blobs(
    did: &Did,
    store: &neco_atproto_repo::blockstore::MemoryBlockStore,
    records: &BTreeMap<String, String>,
) -> Result<BTreeSet<StandardBlobReference>, InactiveImportFailure> {
    let mut references = BTreeSet::new();
    for (path, cid) in records {
        let cid = Cid::new(cid).map_err(InactiveImportFailure::record_cid_mismatch_with_source)?;
        let bytes = store
            .read_block(&cid)
            .map_err(InactiveImportFailure::record_missing_with_source)?
            .ok_or_else(InactiveImportFailure::record_missing)?;
        let record = neco_cbor::decode_dag(&bytes)
            .map_err(InactiveImportFailure::record_dag_cbor_invalid_with_source)?;
        collect_blob_values(
            &record,
            &format!("at://{}/{}", did.as_str(), path),
            &mut references,
        )?;
    }
    Ok(references)
}

fn collect_blob_values(
    value: &CborValue,
    record_uri: &str,
    output: &mut BTreeSet<StandardBlobReference>,
) -> Result<(), InactiveImportFailure> {
    match value {
        CborValue::Map(entries) => {
            if value.get("$type").and_then(CborValue::as_text) == Some("blob") {
                let reference = value
                    .get("ref")
                    .ok_or_else(InactiveImportFailure::record_dag_cbor_invalid)?;
                let cid = neco_atproto_repo::decode_cid_tag(reference)
                    .map_err(InactiveImportFailure::record_dag_cbor_invalid_with_source)?;
                let mime = value
                    .get("mimeType")
                    .and_then(CborValue::as_text)
                    .filter(|mime| !mime.is_empty())
                    .ok_or_else(InactiveImportFailure::record_dag_cbor_invalid)?;
                let _size = value
                    .get("size")
                    .and_then(CborValue::as_unsigned)
                    .ok_or_else(InactiveImportFailure::record_dag_cbor_invalid)?;
                if mime.is_empty() {
                    return Err(InactiveImportFailure::record_dag_cbor_invalid());
                }
                output.insert(StandardBlobReference {
                    cid: cid.as_str().to_owned(),
                    record_uri: record_uri.to_owned(),
                });
                return Ok(());
            }
            for (_, child) in entries {
                collect_blob_values(child, record_uri, output)?;
            }
        }
        CborValue::Array(values) => {
            for child in values {
                collect_blob_values(child, record_uri, output)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_record_path(path: &str) -> Result<(), InactiveImportFailure> {
    let (collection, rkey) = path
        .split_once('/')
        .filter(|(_, rkey)| !rkey.contains('/'))
        .ok_or_else(InactiveImportFailure::record_path_invalid)?;
    Nsid::new(collection).map_err(InactiveImportFailure::record_path_invalid_with_source)?;
    RecordKey::new(rkey).map_err(InactiveImportFailure::record_path_invalid_with_source)?;
    Ok(())
}

fn validate_canonical_record(bytes: &[u8]) -> Result<(), InactiveImportFailure> {
    let value = neco_cbor::decode_dag(bytes)
        .map_err(InactiveImportFailure::record_dag_cbor_invalid_with_source)?;
    if !matches!(value, CborValue::Map(_))
        || neco_cbor::encode_dag(&value)
            .map_err(InactiveImportFailure::record_dag_cbor_invalid_with_source)?
            != bytes
    {
        return Err(InactiveImportFailure::record_dag_cbor_invalid());
    }
    Ok(())
}

fn validate_stored_cid(cid: &str, block: &StoredBlock) -> Result<(), InactiveImportFailure> {
    let expected = neco_cid::Cid::from_multibase(cid)
        .map_err(InactiveImportFailure::record_cid_mismatch_with_source)?;
    let codec = match block.codec {
        StoredBlockCodec::DagCbor => neco_cid::Codec::DagCbor,
        StoredBlockCodec::Raw => neco_cid::Codec::Raw,
    };
    if expected.codec() != codec || computed_cid(codec, &block.bytes)? != expected {
        return Err(InactiveImportFailure::record_cid_mismatch());
    }
    Ok(())
}

fn validate_raw_cid(cid: &str, bytes: &[u8]) -> Result<(), InactiveImportFailure> {
    let expected = neco_cid::Cid::from_multibase(cid)
        .map_err(InactiveImportFailure::blob_cid_mismatch_with_source)?;
    if expected.codec() != neco_cid::Codec::Raw
        || computed_cid(neco_cid::Codec::Raw, bytes)? != expected
    {
        return Err(InactiveImportFailure::blob_cid_mismatch());
    }
    Ok(())
}

fn computed_cid(
    codec: neco_cid::Codec,
    bytes: &[u8],
) -> Result<neco_cid::Cid, InactiveImportFailure> {
    neco_atproto_repo::cid_bridge::compute_cid(codec, bytes)
        .map_err(|cause| InactiveImportFailure::Hash(ContentHashFailure::Cid(cause)))
}

fn map_car_failure(error: neco_atproto_repo::CarDecodeError) -> InactiveImportFailure {
    match error {
        neco_atproto_repo::CarDecodeError::LimitExceeded => {
            InactiveImportFailure::import_limit_exceeded_with_source(error)
        }
        neco_atproto_repo::CarDecodeError::MstVerificationFailed(_) => {
            InactiveImportFailure::mst_invalid_with_source(error)
        }
        neco_atproto_repo::CarDecodeError::BlockCidMismatch(_) => {
            InactiveImportFailure::record_cid_mismatch_with_source(error)
        }
        other => InactiveImportFailure::car_invalid_with_source(other),
    }
}

fn encode_blob_cursor(
    candidate_identity: &str,
    inventory_identity: &str,
    last: &StandardBlobReference,
) -> Result<String, InactiveImportFailure> {
    let bytes = serde_json::to_vec(&MissingBlobCursor {
        candidate_identity: candidate_identity.to_owned(),
        inventory_identity: inventory_identity.to_owned(),
        last: last.clone(),
    })
    .map_err(|err| {
        InactiveImportFailure::persistence_with_source("missing blob cursor serialization", err)
    })?;
    Ok(neco_base64::encode_url(&bytes))
}

fn decode_blob_cursor(cursor: &str) -> Result<MissingBlobCursor, InactiveImportFailure> {
    let bytes = neco_base64::decode_url(cursor)
        .map_err(InactiveImportFailure::cursor_invalid_with_source)?;
    serde_json::from_slice(&bytes).map_err(InactiveImportFailure::cursor_invalid_with_source)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use neco_atproto_core::{Nsid, RecordKey};
    use neco_atproto_identity::EcdsaSignature;
    use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
    use neco_atproto_repo::commit_sign::{CommitSignError, CommitSigner, VerifiedUnsignedCommit};
    use neco_atproto_repo::mutation::{MutationBatch, RepoWrite};
    use neco_atproto_repo::record::RecordLocator;
    use neco_atproto_repo::UnsignedCommitData;
    use neco_atproto_repo::{CarArchive, CarBlock};

    use super::*;
    use crate::builder::PdsBuilder;

    struct FixtureSigner(neco_secp::SecretKey);

    impl FixtureSigner {
        fn new(seed: u8) -> Self {
            Self(neco_secp::SecretKey::from_bytes([seed; 32]).expect("fixture key"))
        }
    }

    impl CommitSigner for FixtureSigner {
        fn sign(&self, unsigned: &VerifiedUnsignedCommit) -> Result<[u8; 64], CommitSignError> {
            self.0
                .sign_ecdsa_prehash(unsigned.prehash().expect("prehash"))
                .map(|signature| signature.to_bytes())
                .map_err(CommitSignError::K256)
        }

        fn sign_prehash(&self, prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
            self.0
                .sign_ecdsa_prehash(prehash)
                .map(|signature| signature.to_bytes())
                .map_err(CommitSignError::K256)
        }
    }

    fn cid_link(cid: &Cid) -> CborValue {
        let mut payload = vec![0];
        payload.extend_from_slice(
            &neco_cid::Cid::from_multibase(cid.as_str())
                .expect("CID")
                .to_bytes(),
        );
        CborValue::Tag(42, Box::new(CborValue::Bytes(payload)))
    }

    fn repository_car(
        did: &Did,
        revision: &str,
        signer_seed: u8,
        blobs: &[(Cid, &'static str)],
    ) -> Vec<u8> {
        repository_car_with_history(did, revision, signer_seed, blobs, false)
    }

    fn repository_car_with_extra_commit_field(car: &[u8]) -> Vec<u8> {
        let parsed = neco_car::parse_v1(car).expect("CAR");
        let old_root = parsed.roots()[0].clone();
        let root_entry = parsed
            .blocks()
            .iter()
            .find(|entry| entry.cid() == &old_root)
            .expect("root block");
        let mut commit = match neco_cbor::decode_dag(root_entry.data()).expect("commit") {
            CborValue::Map(entries) => entries,
            _ => panic!("commit map"),
        };
        commit.push((CborValue::Text("extra".to_owned()), CborValue::Unsigned(1)));
        let changed_bytes = neco_cbor::encode_dag(&CborValue::Map(commit)).expect("changed commit");
        let changed_root =
            neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &changed_bytes).expect("CID");
        let mut blocks = parsed
            .blocks()
            .iter()
            .filter(|entry| entry.cid() != &old_root)
            .map(|entry| (entry.cid().clone(), entry.data().to_vec()))
            .collect::<Vec<_>>();
        blocks.push((changed_root.clone(), changed_bytes));
        let borrowed = blocks
            .iter()
            .map(|(cid, bytes)| (cid.clone(), bytes.as_slice()))
            .collect::<Vec<_>>();
        neco_car::write_v1(&[changed_root], &borrowed).expect("changed CAR")
    }

    fn repository_car_with_history(
        did: &Did,
        revision: &str,
        signer_seed: u8,
        blobs: &[(Cid, &'static str)],
        include_previous: bool,
    ) -> Vec<u8> {
        let blob_values = blobs
            .iter()
            .map(|(cid, mime)| {
                CborValue::Map(vec![
                    (
                        CborValue::Text("$type".to_owned()),
                        CborValue::Text("blob".to_owned()),
                    ),
                    (CborValue::Text("ref".to_owned()), cid_link(cid)),
                    (
                        CborValue::Text("mimeType".to_owned()),
                        CborValue::Text((*mime).to_owned()),
                    ),
                    (CborValue::Text("size".to_owned()), CborValue::Unsigned(4)),
                ])
            })
            .collect();
        let record_bytes = neco_cbor::encode_dag(&CborValue::Map(vec![
            (
                CborValue::Text("$type".to_owned()),
                CborValue::Text("app.bsky.feed.post".to_owned()),
            ),
            (
                CborValue::Text("text".to_owned()),
                CborValue::Text("inactive import".to_owned()),
            ),
            (
                CborValue::Text("blobs".to_owned()),
                CborValue::Array(blob_values),
            ),
        ]))
        .expect("record");
        let record_cid = Cid::new(
            neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &record_bytes)
                .expect("CID")
                .to_multibase(neco_cid::Base::Base32Lower),
        )
        .expect("record CID");
        let mut store = MemoryBlockStore::new();
        store
            .write_block(record_cid.clone(), record_bytes)
            .expect("record block");
        let locator = RecordLocator::new(
            neco_atproto_core::Did::new(did.as_str()).expect("identifier"),
            Nsid::new("app.bsky.feed.post").expect("collection"),
            RecordKey::new("inactive").expect("record key"),
        );
        let signer = FixtureSigner::new(signer_seed);
        let prepared = MutationBatch::new(vec![RepoWrite::create(locator, record_cid, None)], None)
            .apply(
                &store,
                &signer,
                None,
                did.as_str(),
                &neco_atproto_core::Tid::next(None, 1, 0).expect("revision"),
            )
            .expect("MST");
        let data = prepared.signed_commit().data().clone();
        for (cid, bytes) in prepared.into_publication().staged_blocks() {
            store
                .write_block(cid.clone(), bytes.clone())
                .expect("staged block");
        }
        let previous = include_previous.then(|| {
            let unsigned = UnsignedCommitData::new(
                did.as_str().to_owned(),
                "3k7c4o5j7z2aa".to_owned(),
                data.clone(),
                None,
            )
            .expect("previous commit");
            let digest = neco_sha2::Sha256::digest(&unsigned.unsigned_bytes().expect("unsigned"))
                .expect("SHA-256");
            let signature = signer
                .0
                .sign_ecdsa_prehash(digest)
                .expect("signature")
                .to_bytes();
            let bytes = unsigned
                .with_sig(EcdsaSignature::from_array(signature))
                .signed_bytes()
                .expect("signed");
            let cid = Cid::new(
                neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &bytes)
                    .expect("CID")
                    .to_multibase(neco_cid::Base::Base32Lower),
            )
            .expect("previous CID");
            store
                .write_block(cid.clone(), bytes)
                .expect("previous block");
            cid
        });
        let unsigned =
            UnsignedCommitData::new(did.as_str().to_owned(), revision.to_owned(), data, previous)
                .expect("commit");
        let digest = neco_sha2::Sha256::digest(&unsigned.unsigned_bytes().expect("unsigned"))
            .expect("SHA-256");
        let signature = signer
            .0
            .sign_ecdsa_prehash(digest)
            .expect("signature")
            .to_bytes();
        let commit = unsigned.with_sig(EcdsaSignature::from_array(signature));
        let signed_bytes = commit.signed_bytes().expect("signed commit");
        let root = Cid::new(
            neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &signed_bytes)
                .expect("CID")
                .to_multibase(neco_cid::Base::Base32Lower),
        )
        .expect("root CID");
        store
            .write_block(root.clone(), signed_bytes)
            .expect("commit block");
        neco_atproto_repo::export_repo(&store, &root).expect("CAR")
    }

    fn inactive_app(directory: &std::path::Path, did: &Did) -> crate::builder::SdkPdsApp {
        let app = PdsBuilder::new(Did::new("did:web:localhost").expect("server DID"))
            .jwt_secret([42; 32])
            .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
            .data_dir(directory)
            .build_file_test_fixture()
            .expect("file PDS");
        let core = app.state.lock().expect("state");
        let initial = crate::account_lifecycle::AccountDeclaration::initial(
            did.clone(),
            "https://pds.example",
        )
        .expect("initial declaration");
        let crate::account_lifecycle::AccountTransitionOutcome::Applied {
            next: declaration, ..
        } = crate::account_lifecycle::transition_account(
            &initial,
            &crate::account_lifecycle::AccountAction::Deactivate { delete_after: None },
            &crate::account_lifecycle::AccountActor::Owner { did: did.clone() },
            "2026-07-17T00:00:00Z",
        )
        .expect("inactive declaration")
        else {
            panic!("expected deactivation");
        };
        let account_bytes = serde_json::to_vec(&serde_json::json!({
            "did": did.as_str(),
            "handle": "inactive.test",
            "passwordHash": "hash",
            "indexedAt": "2026-07-17T00:00:00Z",
            "hosted": true,
            "stateDeclaration": declaration,
        }))
        .expect("account");
        core.store
            .persistent_clone()
            .expect("persistent")
            .metadata_write()
            .put_account_with_handle(did.as_str(), "inactive.test", &account_bytes)
            .expect("stored account");
        drop(core);
        app
    }

    fn send_http(
        address: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        let mut stream = (0..100)
            .find_map(|_| match TcpStream::connect(address) {
                Ok(stream) => Some(stream),
                Err(_) => {
                    thread::sleep(Duration::from_millis(5));
                    None
                }
            })
            .expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        )
        .expect("request line");
        for (name, value) in headers {
            write!(stream, "{name}: {value}\r\n").expect("header");
        }
        stream.write_all(b"\r\n").expect("header end");
        stream.write_all(body).expect("body");
        let mut response = Vec::new();
        stream.read_to_end(&mut response).expect("response");
        let header_end = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("response headers");
        let status = std::str::from_utf8(&response[..header_end])
            .expect("headers")
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|value| value.parse::<u16>().ok())
            .expect("status");
        (status, response[header_end + 4..].to_vec())
    }

    #[test]
    fn production_candidate_inventory_pagination_upload_and_restart() {
        let directory = tempfile::tempdir().expect("directory");
        let did = Did::new("did:plc:inactiveimport").expect("DID");
        let blob_values = [b"one!".as_slice(), b"two!".as_slice(), b"tri!".as_slice()];
        let blob_cids = blob_values
            .iter()
            .map(|bytes| crate::core::compute_blob_cid(bytes).expect("blob CID"))
            .collect::<Vec<_>>();
        let blob_inputs = blob_cids
            .iter()
            .cloned()
            .map(|cid| (cid, "image/png"))
            .collect::<Vec<_>>();
        let car = repository_car(&did, "3k7c4o5j7z2ab", 0x51, &blob_inputs);
        let app = inactive_app(directory.path(), &did);
        {
            let mut core = app.state.lock().expect("state");
            let (before_heads, before_events) = {
                let persistent = core.store.persistent_clone().expect("persistent");
                (
                    persistent.all_repo_heads().expect("heads"),
                    persistent.all_events().expect("events"),
                )
            };
            let candidate = import_repository(&mut core, &did, &car).expect("import");
            assert_eq!(candidate.records().len(), 1);
            let (after_heads, after_events) = {
                let persistent = core.store.persistent_clone().expect("persistent");
                (
                    persistent.all_repo_heads().expect("heads"),
                    persistent.all_events().expect("events"),
                )
            };
            assert_eq!(after_heads, before_heads);
            assert_eq!(after_events, before_events);

            let first = list_missing_blobs(&mut core, &did, None, Some(2)).expect("first page");
            assert_eq!(first.blobs.len(), 2);
            assert!(first.cursor.is_some());
            let mut altered = decode_blob_cursor(first.cursor.as_deref().expect("cursor"))
                .expect("decode cursor");
            altered.last.cid = "bafk-altered".to_owned();
            let altered_bytes = serde_json::to_vec(&altered).expect("cursor JSON");
            let altered_cursor = neco_base64::encode_url(&altered_bytes);
            assert!(matches!(
                list_missing_blobs(&mut core, &did, Some(&altered_cursor), Some(2)),
                Err(InactiveImportFailure::CursorInvalid { .. })
            ));
            for reference in &first.blobs {
                let bytes = blob_values
                    .iter()
                    .find(|bytes| {
                        crate::core::compute_blob_cid(bytes)
                            .expect("blob CID")
                            .as_str()
                            == reference.cid()
                    })
                    .expect("page blob");
                upload_inactive_blob(&mut core, &did, bytes).expect("page upload");
            }
            let second = list_missing_blobs(&mut core, &did, first.cursor.as_deref(), Some(2))
                .expect("second page");
            assert_eq!(second.blobs.len(), 1);
            assert!(second.cursor.is_none());
            assert!(matches!(
                upload_inactive_blob(&mut core, &did, b"unreferenced"),
                Err(InactiveImportFailure::BlobNotReferenced)
            ));
            for bytes in blob_values {
                upload_inactive_blob(&mut core, &did, bytes).expect("blob upload");
            }
            assert!(list_missing_blobs(&mut core, &did, None, None)
                .expect("complete inventory")
                .blobs
                .is_empty());
        }
        drop(app);

        let reopened = PdsBuilder::new(Did::new("did:web:localhost").expect("server DID"))
            .jwt_secret([42; 32])
            .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
            .data_dir(directory.path())
            .build_file_test_fixture()
            .expect("reopen");
        let core = reopened.state.lock().expect("state");
        let persistent = core.store.persistent_clone().expect("persistent");
        assert!(persistent
            .get_inactive_import_candidate(did.as_str())
            .expect("candidate")
            .is_some());
        assert!(persistent.all_events().expect("events").is_empty());
        assert!(persistent
            .get_repo_head(did.as_str())
            .expect("head")
            .is_none());
    }

    #[test]
    fn production_xrpc_routes_use_the_bounded_inactive_candidate_path() {
        let directory = tempfile::tempdir().expect("directory");
        let did = Did::new("did:plc:inactivexrpc").expect("DID");
        let blob = b"blob";
        let blob_cid = crate::core::compute_blob_cid(blob).expect("blob CID");
        let car = repository_car(
            &did,
            "3k7c4o5j7z2ab",
            0x51,
            &[(blob_cid.clone(), "image/png")],
        );
        let app = inactive_app(directory.path(), &did);
        let access = app
            .state
            .lock()
            .expect("state")
            .issue_session_pair_for_did_str(did.as_str())
            .expect("session")
            .0;
        let state = app.state.clone();
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        thread::spawn(move || {
            app.serve_listener(listener, crate::stderr_connection_failure_sink())
                .expect("serve")
        });
        let bearer = format!("Bearer {access}");

        let (status, _) = send_http(
            address,
            "POST",
            "/xrpc/com.atproto.repo.importRepo",
            &[
                ("authorization", &bearer),
                ("content-type", "application/vnd.ipld.car"),
            ],
            &car,
        );
        assert_eq!(status, 200);
        let (status, body) = send_http(
            address,
            "GET",
            "/xrpc/com.atproto.repo.listMissingBlobs?limit=1",
            &[("authorization", &bearer)],
            &[],
        );
        assert_eq!(status, 200);
        let output: serde_json::Value = serde_json::from_slice(&body).expect("missing blobs");
        assert_eq!(
            output
                .get("blobs")
                .and_then(serde_json::Value::as_array)
                .map(Vec::len),
            Some(1)
        );

        let (status, _) = send_http(
            address,
            "POST",
            "/xrpc/com.atproto.repo.uploadBlob",
            &[
                ("authorization", &bearer),
                ("content-type", "application/octet-stream"),
            ],
            blob,
        );
        assert_eq!(status, 200);
        let (status, body) = send_http(
            address,
            "GET",
            "/xrpc/com.atproto.repo.listMissingBlobs",
            &[("authorization", &bearer)],
            &[],
        );
        assert_eq!(status, 200);
        let output: serde_json::Value = serde_json::from_slice(&body).expect("complete inventory");
        assert!(output
            .get("blobs")
            .and_then(serde_json::Value::as_array)
            .is_some_and(Vec::is_empty));
        let (status, _) = send_http(
            address,
            "POST",
            "/xrpc/app.bsky.actor.putPreferences",
            &[
                ("authorization", &bearer),
                ("content-type", "application/json"),
            ],
            br#"{"preferences":[]}"#,
        );
        assert_eq!(status, 200);
        let core = state.lock().expect("state");
        assert!(core
            .store
            .persistent_clone()
            .expect("persistent")
            .get_inactive_import_candidate(did.as_str())
            .expect("candidate")
            .is_some());
    }

    #[test]
    fn production_import_accepts_export_closure_rejects_missing_and_excludes_surplus_blocks() {
        let did = Did::new("did:plc:inactiveclosure").expect("DID");
        let car = repository_car_with_history(&did, "3k7c4o5j7z2ab", 0x51, &[], true);
        let archive = CarArchive::from_bytes(&car).expect("CAR");
        let root = archive.roots()[0].clone();
        let commit = CommitData::decode(
            &archive
                .blockstore()
                .read_block(&root)
                .expect("root read")
                .expect("root"),
        )
        .expect("commit");
        assert!(commit.prev().is_some());
        let mst_root = commit.data().clone();
        let blocks = archive
            .blockstore()
            .iter()
            .map(|(cid, bytes)| CarBlock::new(cid.clone(), bytes.to_vec()))
            .collect::<Vec<_>>();

        let directory = tempfile::tempdir().expect("directory");
        let app = inactive_app(directory.path(), &did);
        let mut core = app.state.lock().expect("state");
        let missing = CarArchive::from_blocks(
            vec![root.clone()],
            blocks
                .iter()
                .filter(|block| block.cid() != &mst_root)
                .cloned()
                .collect(),
        )
        .expect("missing archive")
        .to_bytes()
        .expect("missing CAR");
        assert!(matches!(
            import_repository(&mut core, &did, &missing),
            Err(InactiveImportFailure::MstInvalid { .. })
        ));

        let unrelated_bytes = neco_cbor::encode_dag(&CborValue::Map(Vec::new())).expect("CBOR");
        let unrelated_cid = Cid::new(
            neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &unrelated_bytes)
                .expect("CID")
                .to_multibase(neco_cid::Base::Base32Lower),
        )
        .expect("CID");
        let mut surplus_blocks = blocks;
        surplus_blocks.push(CarBlock::new(unrelated_cid.clone(), unrelated_bytes));
        let surplus = CarArchive::from_blocks(vec![root], surplus_blocks)
            .expect("surplus archive")
            .to_bytes()
            .expect("surplus CAR");
        let candidate =
            import_repository(&mut core, &did, &surplus).expect("surplus excluded from closure");
        assert!(!candidate.block_cids.contains(unrelated_cid.as_str()));
        let exact = import_repository(&mut core, &did, &car).expect("exact export closure");
        assert_eq!(candidate.block_cids, exact.block_cids);
        assert_eq!(candidate.records, exact.records);
    }

    #[test]
    fn import_rejects_did_signature_revision_and_size_before_candidate_publication() {
        let directory = tempfile::tempdir().expect("directory");
        let did = Did::new("did:plc:inactiveinvalid").expect("DID");
        let other = Did::new("did:plc:otherinvalid").expect("other DID");
        let app = inactive_app(directory.path(), &did);
        let no_blobs = Vec::new();
        let mismatch = repository_car(&other, "3k7c4o5j7z2ab", 0x51, &no_blobs);
        let bad_signature = repository_car(&did, "3k7c4o5j7z2ab", 0x52, &no_blobs);
        let newer = repository_car(&did, "3k7c4o5j7z2ac", 0x51, &no_blobs);
        let older = repository_car(&did, "3k7c4o5j7z2ab", 0x51, &no_blobs);
        let extra_commit_field = repository_car_with_extra_commit_field(&newer);
        let (cid_mismatch_roots, cid_mismatch_entries) =
            neco_car::parse_v1(&newer).expect("CAR").into_parts();
        let mut cid_mismatch_owned = cid_mismatch_entries
            .into_iter()
            .map(neco_car::CarEntry::into_parts)
            .collect::<Vec<_>>();
        cid_mismatch_owned[0].1[0] ^= 1;
        let cid_mismatch_blocks = cid_mismatch_owned
            .iter()
            .map(|(cid, bytes)| (cid.clone(), bytes.as_slice()))
            .collect::<Vec<_>>();
        let cid_mismatch =
            neco_car::write_v1(&cid_mismatch_roots, &cid_mismatch_blocks).expect("corrupt CAR");
        let (_, commit, _) = neco_atproto_repo::import_repo(&newer).expect("valid CAR");
        let mst_root = neco_atproto_repo::core_cid_to_binary(commit.data()).expect("MST CID");
        let missing_mst_car = neco_car::parse_v1(&newer).expect("CAR");
        let missing_mst_blocks = missing_mst_car
            .blocks()
            .iter()
            .filter(|entry| entry.cid() != &mst_root)
            .map(|entry| (entry.cid().clone(), entry.data()))
            .collect::<Vec<_>>();
        let missing_mst =
            neco_car::write_v1(missing_mst_car.roots(), &missing_mst_blocks).expect("missing MST");
        let mut core = app.state.lock().expect("state");
        assert!(matches!(
            import_repository(&mut core, &did, &mismatch),
            Err(InactiveImportFailure::DidMismatch { .. })
        ));
        assert!(matches!(
            import_repository(&mut core, &did, &bad_signature),
            Err(InactiveImportFailure::SignatureInvalid { .. })
        ));
        assert!(matches!(
            import_repository(&mut core, &did, &cid_mismatch),
            Err(InactiveImportFailure::RecordCidMismatch { .. })
        ));
        assert!(matches!(
            import_repository(&mut core, &did, &extra_commit_field),
            Err(InactiveImportFailure::CarInvalid { .. })
        ));
        assert!(matches!(
            import_repository(&mut core, &did, &missing_mst),
            Err(InactiveImportFailure::MstInvalid { .. })
        ));
        import_repository(&mut core, &did, &newer).expect("newer");
        assert!(list_missing_blobs(&mut core, &did, None, None)
            .expect("zero missing blobs")
            .blobs
            .is_empty());
        let root = core
            .store
            .persistent_clone()
            .expect("persistent")
            .get_inactive_import_candidate(did.as_str())
            .expect("candidate read")
            .expect("candidate")
            .root_commit_cid()
            .to_owned();
        assert!(matches!(
            import_repository(&mut core, &did, &older),
            Err(InactiveImportFailure::RevisionOlder)
        ));
        assert!(matches!(
            import_repository(&mut core, &did, &vec![0; MAX_IMPORT_BYTES + 1]),
            Err(InactiveImportFailure::ImportLimitExceeded { .. })
        ));
        assert_eq!(
            core.store
                .persistent_clone()
                .expect("persistent")
                .get_inactive_import_candidate(did.as_str())
                .expect("candidate read")
                .expect("candidate")
                .root_commit_cid(),
            root
        );
    }
}
