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
use crate::persistent_state::{PersistentStateStore, StoredBlock, StoredBlockCodec};
use crate::signing::CommitDidAuthorityReceipt;
use crate::storage_ports::{
    BlobStore, MetadataBatchOp, TABLE_INACTIVE_IMPORT_CANDIDATES, TABLE_MISSING_BLOB_SNAPSHOTS,
    TABLE_REPO_RETENTION,
};

pub const MAX_IMPORT_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_IMPORT_BLOCKS: usize = 200_000;
pub const MAX_IMPORT_BLOCK_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_IMPORT_MST_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InactiveImportFailure {
    PersistentStoreRequired,
    AccountMissing,
    AccountInvalid,
    AccountNotInactive,
    AuthorizationDenied,
    CarInvalid,
    ImportLimitExceeded,
    DidMismatch,
    SignatureInvalid,
    RevisionOlder,
    MstInvalid,
    RecordMissing,
    RecordCidMismatch,
    RecordPathInvalid,
    RecordDagCborInvalid,
    CandidateMissing,
    BlobNotReferenced,
    BlobCidMismatch,
    CursorInvalid,
    LimitInvalid,
    Persistence(String),
    Hash(ContentHashFailure),
}

impl core::fmt::Display for InactiveImportFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for InactiveImportFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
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

    pub(crate) fn validate_with_stores(
        &self,
        blocks: &dyn BlockStore,
        blobs: &dyn BlobStore,
    ) -> Result<(), InactiveImportFailure> {
        if self.identity != self.compute_identity()?
            || Did::new(&self.did).is_err()
            || self.account_observation_identity.is_empty()
            || self.account_observation_revision == 0
            || self.authority_receipt.commit_cid() != self.root_commit_cid
            || self.authority_receipt.did() != self.did
        {
            return Err(InactiveImportFailure::AccountInvalid);
        }
        self.authority_receipt
            .validate_preserved()
            .map_err(|_| InactiveImportFailure::SignatureInvalid)?;
        let mut store = neco_atproto_repo::blockstore::MemoryBlockStore::new();
        for cid_str in &self.block_cids {
            let cid = Cid::new(cid_str).map_err(|_| InactiveImportFailure::RecordCidMismatch)?;
            let bytes = blocks
                .read_block(&cid)
                .map_err(|_| InactiveImportFailure::Persistence("candidate blocks".to_owned()))?
                .ok_or(InactiveImportFailure::RecordMissing)?;
            validate_stored_cid(
                cid_str,
                &StoredBlock {
                    codec: StoredBlockCodec::DagCbor,
                    bytes: bytes.clone(),
                },
            )?;
            store
                .write_block(cid, bytes)
                .map_err(|_| InactiveImportFailure::Persistence("candidate blocks".to_owned()))?;
        }
        for cid_str in &self.uploaded_blob_cids {
            if !self
                .standard_blob_references
                .iter()
                .any(|reference| reference.cid == *cid_str)
            {
                return Err(InactiveImportFailure::BlobNotReferenced);
            }
            if !blobs
                .has_blob(cid_str)
                .map_err(|_| InactiveImportFailure::Persistence("candidate blobs".to_owned()))?
            {
                return Err(InactiveImportFailure::RecordMissing);
            }
        }
        let root_cid =
            Cid::new(&self.root_commit_cid).map_err(|_| InactiveImportFailure::CarInvalid)?;
        let commit_bytes = store
            .read_block(&root_cid)
            .map_err(|_| InactiveImportFailure::Persistence("candidate commit".to_owned()))?
            .ok_or(InactiveImportFailure::RecordMissing)?;
        let commit = decode_canonical_commit(&commit_bytes)?;
        if commit.did().as_str() != self.did || commit.rev().as_str() != self.revision {
            return Err(InactiveImportFailure::DidMismatch);
        }
        self.authority_receipt
            .verify_preserved_commit(&root_cid, &commit, &commit_bytes)
            .map_err(|_| InactiveImportFailure::SignatureInvalid)?;
        verify_import_mst(&store, commit.data())?;
        let (records, mst_nodes) = collect_records_and_nodes(&store, commit.data())?;
        if records != self.records {
            return Err(InactiveImportFailure::MstInvalid);
        }
        let did = Did::new(&self.did).map_err(|_| InactiveImportFailure::DidMismatch)?;
        if collect_standard_blobs(&did, &store, &records)? != self.standard_blob_references {
            return Err(InactiveImportFailure::RecordDagCborInvalid);
        }
        let mut closure = mst_nodes;
        closure.insert(self.root_commit_cid.clone());
        closure.extend(records.values().cloned());
        if closure != self.block_cids {
            return Err(InactiveImportFailure::CarInvalid);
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
            return Err(InactiveImportFailure::CursorInvalid);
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
    let persistent = core
        .repository_store
        .persistent()
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?;
    let availability = inactive_account(&persistent, did)?;
    let _grant = authorize_repository_import(&availability, did)
        .map_err(|_| InactiveImportFailure::AuthorizationDenied)?;
    let limits = ImportRepoLimits {
        max_total_bytes: MAX_IMPORT_BYTES,
        max_block_count: MAX_IMPORT_BLOCKS,
        max_block_bytes: MAX_IMPORT_BLOCK_BYTES,
    };
    let (store, commit, root) =
        import_repo_reader_bounded(reader, content_length, limits).map_err(map_car_failure)?;
    if commit.did() != did {
        return Err(InactiveImportFailure::DidMismatch);
    }
    let signed_commit_bytes = store
        .read_block(&root)
        .map_err(|_| InactiveImportFailure::CarInvalid)?
        .ok_or(InactiveImportFailure::CarInvalid)?;
    if commit
        .signed_bytes()
        .map_err(|_| InactiveImportFailure::CarInvalid)?
        != signed_commit_bytes
    {
        return Err(InactiveImportFailure::CarInvalid);
    }
    let authority_receipt = core
        .repository_signing
        .verify_imported_commit(&root, &commit, &signed_commit_bytes)
        .map_err(|_| InactiveImportFailure::SignatureInvalid)?;
    let records = collect_records(&store, commit.data())?;
    let standard_blob_references = collect_standard_blobs(did, &store, &records)?;
    let previous = persistent
        .get_inactive_import_candidate(did.as_str())
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?;
    if let Some(previous) = &previous {
        if commit.rev().as_str() < previous.revision() {
            return Err(InactiveImportFailure::RevisionOlder);
        }
    }
    let mut block_cids = BTreeSet::new();
    for (cid, bytes) in store.iter() {
        persistent
            .write_block(
                cid.as_str(),
                &StoredBlock {
                    codec: StoredBlockCodec::DagCbor,
                    bytes: bytes.to_vec(),
                },
            )
            .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?;
        block_cids.insert(cid.as_str().to_owned());
    }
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
    candidate.validate_with_stores(persistent.blocks(), persistent.blobs().as_ref())?;

    let previous_identity = previous.map(|prev| prev.identity);
    let snapshot = MissingBlobInventorySnapshot::from_candidate(&candidate)?;
    let mut retention = persistent
        .get_repository_retention(did.as_str())
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?
        .unwrap_or_default();
    if !retention.supersede_inactive_candidate(
        previous_identity.as_deref(),
        &candidate.identity,
        candidate.block_cids.iter().cloned(),
        candidate.all_blob_cids(),
    ) {
        return Err(InactiveImportFailure::Persistence(
            "inactive candidate ownership replacement failed".to_owned(),
        ));
    }
    let candidate_bytes = serde_json::to_vec(&candidate)
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?;
    let snapshot_bytes = serde_json::to_vec(&snapshot)
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?;
    let retention_bytes = serde_json::to_vec(&retention)
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?;
    persistent
        .metadata()
        .apply_batch(&[
            MetadataBatchOp::Put {
                table: TABLE_INACTIVE_IMPORT_CANDIDATES,
                key: did.as_str().to_owned(),
                value: candidate_bytes,
            },
            MetadataBatchOp::Put {
                table: TABLE_MISSING_BLOB_SNAPSHOTS,
                key: did.as_str().to_owned(),
                value: snapshot_bytes,
            },
            MetadataBatchOp::Put {
                table: TABLE_REPO_RETENTION,
                key: did.as_str().to_owned(),
                value: retention_bytes,
            },
        ])
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?;
    Ok(candidate)
}

pub(crate) fn upload_inactive_blob(
    core: &mut PdsCore,
    did: &Did,
    bytes: &[u8],
) -> Result<Cid, InactiveImportFailure> {
    let cid = crate::core::compute_blob_cid(bytes).map_err(InactiveImportFailure::Hash)?;
    let persistent = core
        .repository_store
        .persistent()
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?;
    let availability = inactive_account(&persistent, did)?;
    let _grant = authorize_repository_import(&availability, did)
        .map_err(|_| InactiveImportFailure::AuthorizationDenied)?;
    let mut candidate = persistent
        .get_inactive_import_candidate(did.as_str())
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?
        .ok_or(InactiveImportFailure::CandidateMissing)?;
    if !candidate
        .standard_blob_references
        .iter()
        .any(|reference| reference.cid == cid.as_str())
    {
        return Err(InactiveImportFailure::BlobNotReferenced);
    }
    validate_raw_cid(cid.as_str(), bytes)?;
    persistent
        .put_blob(cid.as_str(), bytes, None)
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?;
    candidate.uploaded_blob_cids.insert(cid.as_str().to_owned());
    candidate.validate_with_stores(persistent.blocks(), persistent.blobs().as_ref())?;
    persistent
        .put_inactive_import_candidate(did.as_str(), &candidate)
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?;
    Ok(cid)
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
    let persistent = core
        .repository_store
        .persistent()
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?;
    let availability = inactive_account(&persistent, did)?;
    let _grant = authorize_repository_import(&availability, did)
        .map_err(|_| InactiveImportFailure::AuthorizationDenied)?;
    let candidate = persistent
        .get_inactive_import_candidate(did.as_str())
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?
        .ok_or(InactiveImportFailure::CandidateMissing)?;
    let mut snapshot = persistent
        .get_missing_blob_snapshot(did.as_str())
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?
        .ok_or(InactiveImportFailure::CursorInvalid)?;
    snapshot.validate(&candidate)?;
    let decoded = cursor.map(decode_blob_cursor).transpose()?;
    if decoded.as_ref().is_some_and(|cursor| {
        cursor.candidate_identity != snapshot.candidate_identity
            || cursor.inventory_identity != snapshot.inventory_identity
            || snapshot.references.binary_search(&cursor.last).is_err()
            || !snapshot.issued_positions.contains(&cursor.last)
    }) {
        return Err(InactiveImportFailure::CursorInvalid);
    }
    let after = decoded.as_ref().map(|cursor| &cursor.last);
    let mut missing = snapshot.references.iter().filter(|reference| {
        after.is_none_or(|last| *reference > last)
            && !candidate.uploaded_blob_cids.contains(&reference.cid)
    });
    let blobs = missing.by_ref().take(limit).cloned().collect::<Vec<_>>();
    let has_more = missing.next().is_some();
    let cursor = has_more.then(|| blobs.last()).flatten().map(|last| {
        encode_blob_cursor(
            &snapshot.candidate_identity,
            &snapshot.inventory_identity,
            last,
        )
    });
    if let Some(last) = blobs.last().filter(|_| cursor.is_some()) {
        snapshot.issued_positions.insert(last.clone());
        persistent
            .put_missing_blob_snapshot(did.as_str(), &snapshot)
            .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?;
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
    let Ok(persistent) = core.repository_store.persistent() else {
        return false;
    };
    inactive_account(&persistent, did).is_ok()
}

fn inactive_account(
    store: &PersistentStateStore,
    did: &Did,
) -> Result<AccountAvailability, InactiveImportFailure> {
    let bytes = store
        .get_account(did.as_str())
        .map_err(|error| InactiveImportFailure::Persistence(error.to_string()))?
        .ok_or(InactiveImportFailure::AccountMissing)?;
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| InactiveImportFailure::AccountInvalid)?;
    if value.get("lifecycle").and_then(serde_json::Value::as_str) != Some("EmbeddedPdsInactive") {
        return Err(InactiveImportFailure::AccountNotInactive);
    }
    let availability: AccountAvailability = serde_json::from_value(
        value
            .get("availability")
            .cloned()
            .ok_or(InactiveImportFailure::AccountInvalid)?,
    )
    .map_err(|_| InactiveImportFailure::AccountInvalid)?;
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
        return Err(InactiveImportFailure::MstInvalid);
    }
    if let Some(previous_depth) = visited.get(node_cid.as_str()) {
        return (*previous_depth == depth)
            .then_some(())
            .ok_or(InactiveImportFailure::MstInvalid);
    }
    visited.insert(node_cid.as_str().to_owned(), depth);
    let node_bytes = store
        .read_block(node_cid)
        .map_err(|_| InactiveImportFailure::MstInvalid)?
        .ok_or(InactiveImportFailure::MstInvalid)?;
    let node = DagCborMstDecoder
        .decode_node(&node_bytes)
        .map_err(|_| InactiveImportFailure::MstInvalid)?;
    if let Some(left) = node.left() {
        collect_mst_record_entries(store, left, depth + 1, visited, result)?;
    }
    for entry in node.entries() {
        let path = entry.key().to_owned();
        let cid = entry.value().clone();
        validate_record_path(&path)?;
        let bytes = store
            .read_block(&cid)
            .map_err(|_| InactiveImportFailure::RecordMissing)?
            .ok_or(InactiveImportFailure::RecordMissing)?;
        let parsed = neco_atproto_repo::core_cid_to_binary(&cid)
            .map_err(|_| InactiveImportFailure::RecordCidMismatch)?;
        if computed_cid(parsed.codec(), &bytes)? != parsed {
            return Err(InactiveImportFailure::RecordCidMismatch);
        }
        validate_canonical_record(&bytes)?;
        if result.insert(path, cid.as_str().to_owned()).is_some() {
            return Err(InactiveImportFailure::MstInvalid);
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
    .map_err(|_| InactiveImportFailure::MstInvalid)
}

fn decode_canonical_commit(bytes: &[u8]) -> Result<CommitData, InactiveImportFailure> {
    let commit = CommitData::decode(bytes).map_err(|_| InactiveImportFailure::CarInvalid)?;
    if commit
        .signed_bytes()
        .map_err(|_| InactiveImportFailure::CarInvalid)?
        != bytes
    {
        return Err(InactiveImportFailure::CarInvalid);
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
        let cid = Cid::new(cid).map_err(|_| InactiveImportFailure::RecordCidMismatch)?;
        let bytes = store
            .read_block(&cid)
            .map_err(|_| InactiveImportFailure::RecordMissing)?
            .ok_or(InactiveImportFailure::RecordMissing)?;
        let record = neco_cbor::decode_dag(&bytes)
            .map_err(|_| InactiveImportFailure::RecordDagCborInvalid)?;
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
                    .ok_or(InactiveImportFailure::RecordDagCborInvalid)?;
                let cid = neco_atproto_repo::decode_cid_tag(reference)
                    .map_err(|_| InactiveImportFailure::RecordDagCborInvalid)?;
                let mime = value
                    .get("mimeType")
                    .and_then(CborValue::as_text)
                    .filter(|mime| !mime.is_empty())
                    .ok_or(InactiveImportFailure::RecordDagCborInvalid)?;
                let _size = value
                    .get("size")
                    .and_then(CborValue::as_unsigned)
                    .ok_or(InactiveImportFailure::RecordDagCborInvalid)?;
                if mime.is_empty() {
                    return Err(InactiveImportFailure::RecordDagCborInvalid);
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
        .ok_or(InactiveImportFailure::RecordPathInvalid)?;
    Nsid::new(collection).map_err(|_| InactiveImportFailure::RecordPathInvalid)?;
    RecordKey::new(rkey).map_err(|_| InactiveImportFailure::RecordPathInvalid)?;
    Ok(())
}

fn validate_canonical_record(bytes: &[u8]) -> Result<(), InactiveImportFailure> {
    let value =
        neco_cbor::decode_dag(bytes).map_err(|_| InactiveImportFailure::RecordDagCborInvalid)?;
    if !matches!(value, CborValue::Map(_))
        || neco_cbor::encode_dag(&value).map_err(|_| InactiveImportFailure::RecordDagCborInvalid)?
            != bytes
    {
        return Err(InactiveImportFailure::RecordDagCborInvalid);
    }
    Ok(())
}

fn validate_stored_cid(cid: &str, block: &StoredBlock) -> Result<(), InactiveImportFailure> {
    let expected =
        neco_cid::Cid::from_multibase(cid).map_err(|_| InactiveImportFailure::RecordCidMismatch)?;
    let codec = match block.codec {
        StoredBlockCodec::DagCbor => neco_cid::Codec::DagCbor,
        StoredBlockCodec::Raw => neco_cid::Codec::Raw,
    };
    if expected.codec() != codec || computed_cid(codec, &block.bytes)? != expected {
        return Err(InactiveImportFailure::RecordCidMismatch);
    }
    Ok(())
}

fn validate_raw_cid(cid: &str, bytes: &[u8]) -> Result<(), InactiveImportFailure> {
    let expected =
        neco_cid::Cid::from_multibase(cid).map_err(|_| InactiveImportFailure::BlobCidMismatch)?;
    if expected.codec() != neco_cid::Codec::Raw
        || computed_cid(neco_cid::Codec::Raw, bytes)? != expected
    {
        return Err(InactiveImportFailure::BlobCidMismatch);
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
            InactiveImportFailure::ImportLimitExceeded
        }
        neco_atproto_repo::CarDecodeError::MstVerificationFailed(_) => {
            InactiveImportFailure::MstInvalid
        }
        neco_atproto_repo::CarDecodeError::BlockCidMismatch(_) => {
            InactiveImportFailure::RecordCidMismatch
        }
        _ => InactiveImportFailure::CarInvalid,
    }
}

fn encode_blob_cursor(
    candidate_identity: &str,
    inventory_identity: &str,
    last: &StandardBlobReference,
) -> String {
    let bytes = serde_json::to_vec(&MissingBlobCursor {
        candidate_identity: candidate_identity.to_owned(),
        inventory_identity: inventory_identity.to_owned(),
        last: last.clone(),
    })
    .expect("missing blob cursor serialization");
    neco_base64::encode_url(&bytes)
}

fn decode_blob_cursor(cursor: &str) -> Result<MissingBlobCursor, InactiveImportFailure> {
    neco_base64::decode_url(cursor)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or(InactiveImportFailure::CursorInvalid)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use neco_atproto_core::{Nsid, RecordKey};
    use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
    use neco_atproto_repo::commit_sign::{CommitSignError, CommitSigner, VerifiedUnsignedCommit};
    use neco_atproto_repo::mutation::{MutationBatch, RepoWrite};
    use neco_atproto_repo::record::RecordLocator;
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
                .map_err(|_| CommitSignError::SignFailed)
        }

        fn sign_prehash(&self, prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
            self.0
                .sign_ecdsa_prehash(prehash)
                .map(|signature| signature.to_bytes())
                .map_err(|_| CommitSignError::SignFailed)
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
            let unsigned = CommitData::new(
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
                .to_bytes()
                .to_vec();
            let bytes = unsigned.with_sig(signature).signed_bytes().expect("signed");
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
            CommitData::new(did.as_str().to_owned(), revision.to_owned(), data, previous)
                .expect("commit");
        let digest = neco_sha2::Sha256::digest(&unsigned.unsigned_bytes().expect("unsigned"))
            .expect("SHA-256");
        let signature = signer
            .0
            .sign_ecdsa_prehash(digest)
            .expect("signature")
            .to_bytes()
            .to_vec();
        let commit = unsigned.with_sig(signature);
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
        let availability = AccountAvailability::from_wire(
            did,
            "https://pds.example",
            false,
            Some("deactivated"),
            1,
        )
        .expect("inactive availability");
        let account_bytes = serde_json::to_vec(&serde_json::json!({
            "did": did.as_str(),
            "handle": "inactive.test",
            "passwordHash": "hash",
            "hosted": true,
            "availability": availability,
            "lifecycle": "EmbeddedPdsInactive",
            "lifecycleRevision": 1,
        }))
        .expect("account");
        core.store
            .put_account(did.as_str(), "inactive.test", &account_bytes)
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
                let persistent = core.repository_store.persistent().expect("persistent");
                (
                    persistent.all_repo_heads().expect("heads"),
                    persistent.all_events().expect("events"),
                )
            };
            let candidate = import_repository(&mut core, &did, &car).expect("import");
            assert_eq!(candidate.records().len(), 1);
            let (after_heads, after_events) = {
                let persistent = core.repository_store.persistent().expect("persistent");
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
            assert_eq!(
                list_missing_blobs(&mut core, &did, Some(&altered_cursor), Some(2)),
                Err(InactiveImportFailure::CursorInvalid)
            );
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
            assert_eq!(
                upload_inactive_blob(&mut core, &did, b"unreferenced"),
                Err(InactiveImportFailure::BlobNotReferenced)
            );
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
        let persistent = core.repository_store.persistent().expect("persistent");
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
        thread::spawn(move || app.serve_listener(listener).expect("serve"));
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
            .repository_store
            .persistent()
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
        assert_eq!(
            import_repository(&mut core, &did, &missing),
            Err(InactiveImportFailure::MstInvalid)
        );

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
        assert_eq!(
            import_repository(&mut core, &did, &mismatch),
            Err(InactiveImportFailure::DidMismatch)
        );
        assert_eq!(
            import_repository(&mut core, &did, &bad_signature),
            Err(InactiveImportFailure::SignatureInvalid)
        );
        assert_eq!(
            import_repository(&mut core, &did, &cid_mismatch),
            Err(InactiveImportFailure::RecordCidMismatch)
        );
        assert_eq!(
            import_repository(&mut core, &did, &extra_commit_field),
            Err(InactiveImportFailure::CarInvalid)
        );
        assert_eq!(
            import_repository(&mut core, &did, &missing_mst),
            Err(InactiveImportFailure::MstInvalid)
        );
        import_repository(&mut core, &did, &newer).expect("newer");
        assert!(list_missing_blobs(&mut core, &did, None, None)
            .expect("zero missing blobs")
            .blobs
            .is_empty());
        let root = core
            .repository_store
            .persistent()
            .expect("persistent")
            .get_inactive_import_candidate(did.as_str())
            .expect("candidate read")
            .expect("candidate")
            .root_commit_cid()
            .to_owned();
        assert_eq!(
            import_repository(&mut core, &did, &older),
            Err(InactiveImportFailure::RevisionOlder)
        );
        assert_eq!(
            import_repository(&mut core, &did, &vec![0; MAX_IMPORT_BYTES + 1]),
            Err(InactiveImportFailure::ImportLimitExceeded)
        );
        assert_eq!(
            core.repository_store
                .persistent()
                .expect("persistent")
                .get_inactive_import_candidate(did.as_str())
                .expect("candidate read")
                .expect("candidate")
                .root_commit_cid(),
            root
        );
    }
}
