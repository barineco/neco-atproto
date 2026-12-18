//! Read-only CAR archive helpers built on top of block storage.

use crate::blockstore::{BlockStore, MemoryBlockStore};
use crate::cid_bridge::{binary_cid_to_core, compute_cid, core_cid_to_binary, CidBridgeError};
use crate::commit_data::{CommitData, CommitDecodeError};
use crate::commit_verify::{verify_commit_signature, CommitVerifyError, SigningKey};
use crate::covering_proof::{get_covering_proof_bounded, CoveringProofLimits};
use crate::dag_cbor_mst::DagCborMstDecoder;
use crate::mst::MstWalker;
use crate::mst::{MstError, MstNodeDecoder};
use crate::mst_verify::{MstVerifyError, MstVerifyLimits};
use core::{fmt, mem};
use neco_atproto_core::Cid;
use std::collections::BTreeMap;
use std::io::Read;

#[derive(Debug)]
pub enum CarDecodeError {
    DuplicateBlock(Cid),
    MissingCarRoot,
    MissingRoot(Cid),
    InvalidRootCount,
    BlockCidMismatch(Cid),
    LimitExceeded,
    LengthOverflow(std::num::TryFromIntError),
    InvalidCar(neco_car::CarError),
    InvalidCid(CidBridgeError),
    BlockStoreFailed,
    CommitDecodeFailed(CommitDecodeError),
    MstVerificationFailed(MstVerifyError),
    Store {
        operation: &'static str,
        cid: Cid,
        cause: Box<crate::blockstore::BlockStoreError>,
    },
    Allocation {
        offset: usize,
        requested: usize,
        cause: Box<std::collections::TryReserveError>,
    },
    Closure(Box<CarEncodeError>),
    Io {
        operation: &'static str,
        offset: usize,
        cause: Box<std::io::Error>,
    },
    Path {
        commit: Cid,
        cause: crate::record::RepositoryPathError,
    },
}

#[derive(Debug)]
pub enum CarEncodeError {
    InvalidCid(CidBridgeError),
    WriteFailed(neco_car::CarError),
    BlockNotFound(Cid),
    BlockStoreFailed,
    CommitDecodeFailed(CommitDecodeError),
    MstTraversalFailed(MstError),
    Store {
        operation: &'static str,
        cid: Cid,
        cause: Box<crate::blockstore::BlockStoreError>,
    },
    LimitExceeded,
    BaseIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordProofOutcome {
    Inclusion(Cid),
    Exclusion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentHeadSnapshot {
    did: String,
    signed_commit_cid: Cid,
    generation: String,
    revision: String,
}

impl CurrentHeadSnapshot {
    pub fn verify<S: BlockStore>(
        store: &S,
        did: impl Into<String>,
        signed_commit_cid: Cid,
        generation: impl Into<String>,
    ) -> Result<Self, RecordProofError> {
        let did = did.into();
        crate::cid_bridge::repository_cid(&signed_commit_cid)
            .map_err(|cause| RecordProofError::CarDecode(CarDecodeError::InvalidCid(cause)))?;
        let commit_bytes = store
            .read_block(&signed_commit_cid)
            .map_err(|cause| {
                RecordProofError::CarDecode(CarDecodeError::Store {
                    operation: "snapshot commit read",
                    cid: signed_commit_cid.clone(),
                    cause: Box::new(cause),
                })
            })?
            .ok_or(RecordProofError::StaleHeadSnapshot)?;
        let parsed = core_cid_to_binary(&signed_commit_cid)
            .map_err(|error| RecordProofError::CarEncode(CarEncodeError::InvalidCid(error)))?;
        let actual = compute_cid(parsed.codec(), &commit_bytes)
            .map_err(|error| RecordProofError::CarEncode(CarEncodeError::InvalidCid(error)))?;
        if actual != parsed {
            return Err(RecordProofError::BlockCidMismatch(signed_commit_cid));
        }
        let commit = CommitData::decode(&commit_bytes).map_err(|error| {
            RecordProofError::CarDecode(CarDecodeError::CommitDecodeFailed(error))
        })?;
        if commit.did().as_str() != did {
            return Err(RecordProofError::CommitDidMismatch);
        }
        Ok(Self {
            did,
            signed_commit_cid,
            generation: generation.into(),
            revision: commit.rev().as_str().to_owned(),
        })
    }

    pub fn did(&self) -> &str {
        &self.did
    }
    pub fn signed_commit_cid(&self) -> &Cid {
        &self.signed_commit_cid
    }
    pub fn generation(&self) -> &str {
        &self.generation
    }
    pub fn revision(&self) -> &str {
        &self.revision
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordProofLimits {
    pub max_total_bytes: usize,
    pub max_block_count: usize,
    pub max_block_bytes: usize,
    pub max_depth: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportRepoLimits {
    pub max_total_bytes: usize,
    pub max_block_count: usize,
    pub max_block_bytes: usize,
}

impl Default for ImportRepoLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: 256 * 1024 * 1024,
            max_block_count: 1_000_000,
            max_block_bytes: 1024 * 1024,
        }
    }
}

#[derive(Debug)]
pub enum RecordProofError {
    CarDecode(CarDecodeError),
    CarEncode(CarEncodeError),
    InvalidRootCount,
    RootCidMismatch,
    CommitDidMismatch,
    CommitSignature(CommitVerifyError),
    Mst(MstError),
    BlockCidMismatch(Cid),
    MissingRecordBlock(Cid),
    OutcomeMismatch {
        expected: RecordProofOutcome,
        actual: RecordProofOutcome,
    },
    StaleHeadSnapshot,
    LimitExceeded,
    Path(crate::record::RepositoryPathError),
}

impl fmt::Display for RecordProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "record proof error: {self:?}")
    }
}

impl std::error::Error for RecordProofError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CarDecode(cause) => Some(cause),
            Self::CarEncode(cause) => Some(cause),
            Self::CommitSignature(cause) => Some(cause),
            Self::Mst(cause) => Some(cause),
            Self::Path(cause) => Some(cause),
            _ => None,
        }
    }
}

impl fmt::Display for CarDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateBlock(cid) => write!(f, "duplicate block: {}", cid.as_str()),
            Self::MissingCarRoot => f.write_str("missing CAR root"),
            Self::MissingRoot(cid) => write!(f, "missing root block: {}", cid.as_str()),
            Self::InvalidRootCount => f.write_str("CAR must contain exactly one root"),
            Self::BlockCidMismatch(cid) => {
                write!(f, "block bytes do not match CID: {}", cid.as_str())
            }
            Self::LimitExceeded => f.write_str("CAR import limit exceeded"),
            Self::LengthOverflow(err) => write!(f, "CAR length overflows usize: {err}"),
            Self::InvalidCar(err) => write!(f, "invalid CAR: {err}"),
            Self::InvalidCid(err) => write!(f, "invalid CID: {err}"),
            Self::BlockStoreFailed => f.write_str("failed to access block store"),
            Self::CommitDecodeFailed(err) => write!(f, "failed to decode commit: {err}"),
            Self::MstVerificationFailed(err) => write!(f, "MST verification failed: {err}"),
            Self::Store {
                operation,
                cid,
                cause,
            } => write!(f, "{operation} {}: {cause}", cid.as_str()),
            Self::Io {
                operation,
                offset,
                cause,
            } => write!(f, "{operation} at {offset}: {cause}"),
            Self::Allocation {
                offset,
                requested,
                cause,
            } => write!(
                f,
                "CAR allocation at {offset} for {requested} bytes: {cause}"
            ),
            Self::Closure(cause) => write!(f, "import reachable closure: {cause}"),
            Self::Path { commit, cause } => {
                write!(f, "import repository {}: {cause}", commit.as_str())
            }
        }
    }
}

impl std::error::Error for CarDecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::LengthOverflow(cause) => Some(cause),
            Self::InvalidCar(cause) => Some(cause),
            Self::InvalidCid(cause) => Some(cause),
            Self::CommitDecodeFailed(cause) => Some(cause),
            Self::MstVerificationFailed(cause) => Some(cause),
            Self::Store { cause, .. } => Some(cause.as_ref()),
            Self::Allocation { cause, .. } => Some(cause.as_ref()),
            Self::Closure(cause) => Some(cause.as_ref()),
            Self::Io { cause, .. } => Some(cause.as_ref()),
            Self::Path { cause, .. } => Some(cause),
            _ => None,
        }
    }
}

impl PartialEq for CarDecodeError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::DuplicateBlock(a), Self::DuplicateBlock(b)) => a == b,
            (Self::MissingCarRoot, Self::MissingCarRoot) => true,
            (Self::MissingRoot(a), Self::MissingRoot(b)) => a == b,
            (Self::BlockCidMismatch(a), Self::BlockCidMismatch(b)) => a == b,
            _ => mem::discriminant(self) == mem::discriminant(other),
        }
    }
}

impl Eq for CarDecodeError {}

impl fmt::Display for CarEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCid(err) => write!(f, "invalid CID: {err}"),
            Self::WriteFailed(err) => write!(f, "failed to encode CAR: {err}"),
            Self::BlockNotFound(cid) => write!(f, "block not found: {}", cid.as_str()),
            Self::BlockStoreFailed => f.write_str("failed to access block store"),
            Self::CommitDecodeFailed(err) => write!(f, "failed to decode commit: {err}"),
            Self::MstTraversalFailed(err) => write!(f, "failed to traverse MST: {err}"),
            Self::Store {
                operation,
                cid,
                cause,
            } => write!(f, "{operation} {}: {cause}", cid.as_str()),
            Self::LimitExceeded => f.write_str("CAR export limit exceeded"),
            Self::BaseIdentity => {
                f.write_str("diff base DID/revision does not precede current head")
            }
        }
    }
}

impl std::error::Error for CarEncodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidCid(cause) => Some(cause),
            Self::WriteFailed(cause) => Some(cause),
            Self::CommitDecodeFailed(cause) => Some(cause),
            Self::MstTraversalFailed(cause) => Some(cause),
            Self::Store { cause, .. } => Some(cause.as_ref()),
            _ => None,
        }
    }
}

impl PartialEq for CarEncodeError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::BlockNotFound(a), Self::BlockNotFound(b)) => a == b,
            _ => mem::discriminant(self) == mem::discriminant(other),
        }
    }
}

impl Eq for CarEncodeError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarBlock {
    cid: Cid,
    bytes: Vec<u8>,
}

impl CarBlock {
    pub fn new(cid: Cid, bytes: Vec<u8>) -> Self {
        Self { cid, bytes }
    }

    pub fn cid(&self) -> &Cid {
        &self.cid
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Debug, Clone)]
pub struct CarArchive {
    roots: Vec<Cid>,
    blocks: MemoryBlockStore,
}

impl CarArchive {
    pub fn from_blocks(roots: Vec<Cid>, blocks: Vec<CarBlock>) -> Result<Self, CarDecodeError> {
        let mut store = MemoryBlockStore::new();

        for block in blocks {
            let cid = block.cid;
            let binary_cid = core_cid_to_binary(&cid).map_err(CarDecodeError::InvalidCid)?;
            let actual = compute_cid(binary_cid.codec(), &block.bytes)
                .map_err(CarDecodeError::InvalidCid)?;
            if actual != binary_cid {
                return Err(CarDecodeError::BlockCidMismatch(cid));
            }
            match store
                .read_block(&cid)
                .map_err(|cause| CarDecodeError::Store {
                    operation: "archive duplicate read",
                    cid: cid.clone(),
                    cause: Box::new(cause),
                })? {
                Some(existing) if existing != block.bytes => {
                    return Err(CarDecodeError::DuplicateBlock(cid))
                }
                Some(_) => {}
                None => {
                    store
                        .write_block(cid.clone(), block.bytes)
                        .map_err(|cause| CarDecodeError::Store {
                            operation: "archive block write",
                            cid,
                            cause: Box::new(cause),
                        })?;
                }
            }
        }

        if let Some(root) = roots.first() {
            let block = store
                .read_block(root)
                .map_err(|cause| CarDecodeError::Store {
                    operation: "archive root read",
                    cid: root.clone(),
                    cause: Box::new(cause),
                })?;
            if block.is_none() {
                return Err(CarDecodeError::MissingRoot(root.clone()));
            }
        }

        Ok(Self {
            roots,
            blocks: store,
        })
    }

    pub fn from_bytes(input: &[u8]) -> Result<Self, CarDecodeError> {
        let (blocks, roots) = decode_repo_frames(
            &mut std::io::Cursor::new(input),
            input.len(),
            ImportRepoLimits::default(),
        )?;
        Ok(Self { roots, blocks })
    }

    fn from_bytes_bounded(
        input: &[u8],
        limits: RecordProofLimits,
    ) -> Result<Self, RecordProofError> {
        let (blocks, roots) = decode_repo_frames(
            &mut std::io::Cursor::new(input),
            input.len(),
            ImportRepoLimits {
                max_total_bytes: limits.max_total_bytes,
                max_block_count: limits.max_block_count,
                max_block_bytes: limits.max_block_bytes,
            },
        )
        .map_err(|cause| match cause {
            CarDecodeError::LimitExceeded => RecordProofError::LimitExceeded,
            other => RecordProofError::CarDecode(other),
        })?;
        Ok(Self { roots, blocks })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CarEncodeError> {
        let roots = self
            .roots
            .iter()
            .map(|cid| core_cid_to_binary(cid).map_err(CarEncodeError::InvalidCid))
            .collect::<Result<Vec<_>, _>>()?;
        let blocks = self
            .blocks
            .iter()
            .map(|(cid, data)| {
                let cid = core_cid_to_binary(cid).map_err(CarEncodeError::InvalidCid)?;
                Ok((cid, data))
            })
            .collect::<Result<Vec<_>, CarEncodeError>>()?;

        neco_car::write_v1(&roots, &blocks).map_err(CarEncodeError::WriteFailed)
    }

    pub fn roots(&self) -> &[Cid] {
        &self.roots
    }

    pub fn blockstore(&self) -> &MemoryBlockStore {
        &self.blocks
    }
}

pub fn export_repo<S: BlockStore>(store: &S, commit_cid: &Cid) -> Result<Vec<u8>, CarEncodeError> {
    export_repo_bounded(store, commit_cid, ImportRepoLimits::default())
}

pub fn export_repo_bounded<S: BlockStore>(
    store: &S,
    commit_cid: &Cid,
    limits: ImportRepoLimits,
) -> Result<Vec<u8>, CarEncodeError> {
    crate::cid_bridge::repository_cid(commit_cid).map_err(CarEncodeError::InvalidCid)?;
    let commit_bytes = read_required_block(store, commit_cid)?;
    let commit = CommitData::decode(&commit_bytes).map_err(CarEncodeError::CommitDecodeFailed)?;
    MstWalker::new(store, &DagCborMstDecoder)
        .with_limits(MstVerifyLimits {
            max_blocks: limits.max_block_count,
            max_bytes: limits.max_total_bytes,
            max_node_bytes: limits.max_block_bytes,
            ..Default::default()
        })
        .verified_map(commit.data())
        .map_err(CarEncodeError::MstTraversalFailed)?;
    let mut blocks = BTreeMap::new();

    let mut total = 0;
    insert_block(
        &mut blocks,
        commit_cid.clone(),
        commit_bytes,
        limits,
        &mut total,
    )?;
    collect_mst_blocks(
        store,
        commit.data(),
        &mut blocks,
        None,
        &mut std::collections::BTreeSet::new(),
        limits,
        &mut total,
    )?;

    let root = core_cid_to_binary(commit_cid).map_err(CarEncodeError::InvalidCid)?;
    let sorted_blocks = blocks
        .values()
        .map(|(cid, bytes)| {
            core_cid_to_binary(cid)
                .map(|binary| (binary, bytes.as_slice()))
                .map_err(CarEncodeError::InvalidCid)
        })
        .collect::<Result<Vec<_>, _>>()?;

    neco_car::write_v1(&[root], &sorted_blocks).map_err(CarEncodeError::WriteFailed)
}

pub fn build_diff_car(
    store: &dyn BlockStore,
    prev_commit_cid: Option<&Cid>,
    new_commit_cid: &Cid,
) -> Result<Vec<u8>, CarEncodeError> {
    crate::cid_bridge::repository_cid(new_commit_cid).map_err(CarEncodeError::InvalidCid)?;
    let new_commit_bytes = read_required_block(store, new_commit_cid)?;
    let new_commit =
        CommitData::decode(&new_commit_bytes).map_err(CarEncodeError::CommitDecodeFailed)?;
    let mut new_blocks = BTreeMap::new();

    let limits = ImportRepoLimits::default();
    let mut total = 0;
    insert_block(
        &mut new_blocks,
        new_commit_cid.clone(),
        new_commit_bytes,
        limits,
        &mut total,
    )?;
    let old = match prev_commit_cid {
        Some(previous) => {
            let bytes = read_required_block(store, previous)?;
            let previous =
                CommitData::decode(&bytes).map_err(CarEncodeError::CommitDecodeFailed)?;
            if previous.did() != new_commit.did()
                || previous.rev().as_str() >= new_commit.rev().as_str()
            {
                return Err(CarEncodeError::BaseIdentity);
            }
            Some(previous)
        }
        None => None,
    };
    let diff = crate::mst_diff::diff_mst(
        store,
        &DagCborMstDecoder,
        old.as_ref().map(CommitData::data),
        new_commit.data(),
    )
    .map_err(CarEncodeError::MstTraversalFailed)?;
    let selected = diff
        .iter()
        .filter_map(|entry| entry.new_cid.as_ref().map(|cid| cid.as_str().to_owned()))
        .collect::<std::collections::BTreeSet<_>>();
    collect_mst_blocks(
        store,
        new_commit.data(),
        &mut new_blocks,
        Some(&selected),
        &mut std::collections::BTreeSet::new(),
        limits,
        &mut total,
    )?;

    let root = core_cid_to_binary(new_commit_cid).map_err(CarEncodeError::InvalidCid)?;
    let sorted_blocks = new_blocks
        .values()
        .map(|(cid, bytes)| {
            core_cid_to_binary(cid)
                .map(|binary| (binary, bytes.as_slice()))
                .map_err(CarEncodeError::InvalidCid)
        })
        .collect::<Result<Vec<_>, _>>()?;

    neco_car::write_v1(&[root], &sorted_blocks).map_err(CarEncodeError::WriteFailed)
}

pub fn build_record_proof_car<S: BlockStore>(
    store: &S,
    snapshot: &CurrentHeadSnapshot,
    path: &str,
    limits: RecordProofLimits,
) -> Result<(Vec<u8>, RecordProofOutcome), RecordProofError> {
    crate::record::RepositoryPath::parse(path).map_err(RecordProofError::Path)?;
    let commit_cid = snapshot.signed_commit_cid();
    let commit_bytes =
        read_required_block(store, commit_cid).map_err(RecordProofError::CarEncode)?;
    if limits.max_block_count == 0
        || commit_bytes.len() > limits.max_block_bytes
        || commit_bytes.len() > limits.max_total_bytes
    {
        return Err(RecordProofError::LimitExceeded);
    }
    let commit = CommitData::decode(&commit_bytes)
        .map_err(|error| RecordProofError::CarEncode(CarEncodeError::CommitDecodeFailed(error)))?;
    if commit.did().as_str() != snapshot.did() || commit.rev().as_str() != snapshot.revision() {
        return Err(RecordProofError::StaleHeadSnapshot);
    }
    let proof = get_covering_proof_bounded(
        commit.data(),
        path,
        store,
        CoveringProofLimits {
            max_block_count: limits.max_block_count - 1,
            max_block_bytes: limits.max_block_bytes,
            max_total_bytes: limits.max_total_bytes - commit_bytes.len(),
            max_depth: limits.max_depth,
        },
    )
    .map_err(|error| match error {
        MstError::LimitExceeded => RecordProofError::LimitExceeded,
        other => RecordProofError::Mst(other),
    })?;
    let record_cid = MstWalker::new(store, &DagCborMstDecoder)
        .find(commit.data(), path)
        .map_err(RecordProofError::Mst)?;
    let mut blocks = Vec::with_capacity(proof.blocks().len() + 2);
    blocks.push(CarBlock::new(commit_cid.clone(), commit_bytes));
    for (cid, bytes) in proof.blocks() {
        blocks.push(CarBlock::new(cid.clone(), bytes.clone()));
    }
    let outcome = match record_cid {
        Some(cid) => {
            let bytes = read_required_block(store, &cid).map_err(RecordProofError::CarEncode)?;
            let proof_bytes = blocks.iter().try_fold(0usize, |total, block| {
                total.checked_add(block.bytes().len())
            });
            if blocks.len() >= limits.max_block_count
                || bytes.len() > limits.max_block_bytes
                || proof_bytes
                    .and_then(|total| total.checked_add(bytes.len()))
                    .is_none_or(|total| total > limits.max_total_bytes)
            {
                return Err(RecordProofError::LimitExceeded);
            }
            blocks.push(CarBlock::new(cid.clone(), bytes));
            RecordProofOutcome::Inclusion(cid)
        }
        None => RecordProofOutcome::Exclusion,
    };
    let archive = CarArchive::from_blocks(vec![commit_cid.clone()], blocks)
        .map_err(RecordProofError::CarDecode)?;
    let bytes = archive.to_bytes().map_err(RecordProofError::CarEncode)?;
    let depth = record_proof_depth(store, commit.data(), path, limits.max_depth)?;
    enforce_record_proof_limits(&archive, bytes.len(), depth, limits)?;
    Ok((bytes, outcome))
}

pub fn verify_record_proof_car(
    bytes: &[u8],
    proof_snapshot: &CurrentHeadSnapshot,
    current_snapshot: &CurrentHeadSnapshot,
    path: &str,
    expected_outcome: RecordProofOutcome,
    signing_key: &SigningKey,
    limits: RecordProofLimits,
) -> Result<(), RecordProofError> {
    let actual = inspect_record_proof_car(
        bytes,
        proof_snapshot,
        current_snapshot,
        path,
        signing_key,
        limits,
    )?;
    if actual != expected_outcome {
        return Err(RecordProofError::OutcomeMismatch {
            expected: expected_outcome,
            actual,
        });
    }
    Ok(())
}

/// Verifies a record proof against the currently observed signed head and returns its outcome.
pub fn inspect_record_proof_car(
    bytes: &[u8],
    proof_snapshot: &CurrentHeadSnapshot,
    current_snapshot: &CurrentHeadSnapshot,
    path: &str,
    signing_key: &SigningKey,
    limits: RecordProofLimits,
) -> Result<RecordProofOutcome, RecordProofError> {
    crate::record::RepositoryPath::parse(path).map_err(RecordProofError::Path)?;
    if proof_snapshot != current_snapshot {
        return Err(RecordProofError::StaleHeadSnapshot);
    }
    let archive = CarArchive::from_bytes_bounded(bytes, limits)?;
    if archive.roots().is_empty() {
        return Err(RecordProofError::InvalidRootCount);
    }
    if archive.roots().first() != Some(proof_snapshot.signed_commit_cid()) {
        return Err(RecordProofError::RootCidMismatch);
    }
    for (cid, block) in archive.blockstore().iter() {
        let parsed = core_cid_to_binary(cid)
            .map_err(|error| RecordProofError::CarEncode(CarEncodeError::InvalidCid(error)))?;
        let actual = compute_cid(parsed.codec(), block)
            .map_err(|error| RecordProofError::CarEncode(CarEncodeError::InvalidCid(error)))?;
        if actual != parsed {
            return Err(RecordProofError::BlockCidMismatch(cid.clone()));
        }
    }
    let commit_bytes = archive
        .blockstore()
        .read_block(proof_snapshot.signed_commit_cid())
        .map_err(|cause| {
            RecordProofError::CarDecode(CarDecodeError::Store {
                operation: "proof commit read",
                cid: proof_snapshot.signed_commit_cid().clone(),
                cause: Box::new(cause),
            })
        })?
        .ok_or_else(|| {
            RecordProofError::CarDecode(CarDecodeError::MissingRoot(
                proof_snapshot.signed_commit_cid().clone(),
            ))
        })?;
    let commit = CommitData::decode(&commit_bytes)
        .map_err(|error| RecordProofError::CarDecode(CarDecodeError::CommitDecodeFailed(error)))?;
    if commit.did().as_str() != proof_snapshot.did()
        || commit.rev().as_str() != proof_snapshot.revision()
    {
        return Err(RecordProofError::CommitDidMismatch);
    }
    verify_commit_signature(&commit, signing_key).map_err(RecordProofError::CommitSignature)?;
    let depth = record_proof_depth(archive.blockstore(), commit.data(), path, limits.max_depth)?;
    enforce_record_proof_limits(&archive, bytes.len(), depth, limits)?;
    let found = MstWalker::new(archive.blockstore(), &DagCborMstDecoder)
        .find(commit.data(), path)
        .map_err(RecordProofError::Mst)?;
    let actual = match found {
        Some(cid) => {
            if archive
                .blockstore()
                .read_block(&cid)
                .map_err(|cause| {
                    RecordProofError::CarDecode(CarDecodeError::Store {
                        operation: "proof record read",
                        cid: cid.clone(),
                        cause: Box::new(cause),
                    })
                })?
                .is_none()
            {
                return Err(RecordProofError::MissingRecordBlock(cid));
            }
            RecordProofOutcome::Inclusion(cid)
        }
        None => RecordProofOutcome::Exclusion,
    };
    Ok(actual)
}

fn record_proof_depth<S: BlockStore>(
    store: &S,
    root: &Cid,
    key: &str,
    max_depth: usize,
) -> Result<usize, RecordProofError> {
    let mut cid = root.clone();
    let mut depth = 0usize;
    loop {
        depth = depth.saturating_add(1);
        if depth > max_depth {
            return Err(RecordProofError::LimitExceeded);
        }
        let bytes = store
            .read_block(&cid)
            .map_err(|cause| {
                RecordProofError::Mst(MstError::Store {
                    operation: "proof depth read",
                    cid: cid.clone(),
                    cause: Box::new(cause),
                })
            })?
            .ok_or_else(|| RecordProofError::Mst(MstError::BlockNotFound(cid.clone())))?;
        let node = DagCborMstDecoder
            .decode_node(&bytes)
            .map_err(RecordProofError::Mst)?;
        let entries = node.entries();
        let next = match entries.iter().position(|entry| entry.key() >= key) {
            Some(ge) => {
                if entries.get(ge).is_some_and(|entry| entry.key() == key) {
                    return Ok(depth);
                }
                match ge.checked_sub(1) {
                    Some(prev) => entries.get(prev).and_then(|entry| entry.tree()),
                    None => node.left(),
                }
            }
            None => match entries.last() {
                Some(last) => last.tree(),
                None => node.left(),
            },
        };
        match next {
            Some(next) => cid = next.clone(),
            None => return Ok(depth),
        }
    }
}

fn enforce_record_proof_limits(
    archive: &CarArchive,
    total_bytes: usize,
    depth: usize,
    limits: RecordProofLimits,
) -> Result<(), RecordProofError> {
    if total_bytes > limits.max_total_bytes
        || archive.blockstore().iter().count() > limits.max_block_count
        || archive
            .blockstore()
            .iter()
            .any(|(_, bytes)| bytes.len() > limits.max_block_bytes)
        || depth > limits.max_depth
    {
        return Err(RecordProofError::LimitExceeded);
    }
    Ok(())
}

pub fn import_repo(
    car_bytes: &[u8],
) -> Result<(MemoryBlockStore, CommitData, Cid), CarDecodeError> {
    import_repo_bounded(car_bytes, ImportRepoLimits::default())
}

pub fn import_repo_bounded(
    car_bytes: &[u8],
    limits: ImportRepoLimits,
) -> Result<(MemoryBlockStore, CommitData, Cid), CarDecodeError> {
    import_repo_reader_bounded(
        &mut std::io::Cursor::new(car_bytes),
        car_bytes.len(),
        limits,
    )
}

pub fn import_repo_reader_bounded<R: Read>(
    reader: &mut R,
    total_bytes: usize,
    limits: ImportRepoLimits,
) -> Result<(MemoryBlockStore, CommitData, Cid), CarDecodeError> {
    let (store, roots) = decode_repo_frames(reader, total_bytes, limits)?;
    let root_cid = roots.first().ok_or(CarDecodeError::MissingCarRoot)?.clone();
    crate::cid_bridge::repository_cid(&root_cid).map_err(CarDecodeError::InvalidCid)?;
    let commit_bytes = store
        .read_block(&root_cid)
        .map_err(|cause| CarDecodeError::Store {
            operation: "import commit read",
            cid: root_cid.clone(),
            cause: Box::new(cause),
        })?
        .ok_or_else(|| CarDecodeError::MissingRoot(root_cid.clone()))?;
    let commit = CommitData::decode(&commit_bytes).map_err(CarDecodeError::CommitDecodeFailed)?;
    let records = crate::mst_verify::verified_mst_map_bounded(
        &store,
        &DagCborMstDecoder,
        commit.data(),
        import_mst_limits(limits.max_block_count),
    )
    .map_err(CarDecodeError::MstVerificationFailed)?;
    for path in records.keys() {
        crate::record::RepositoryPath::parse(path).map_err(|cause| CarDecodeError::Path {
            commit: root_cid.clone(),
            cause,
        })?;
    }
    let mut reachable = BTreeMap::new();
    let mut total = 0;
    insert_block(
        &mut reachable,
        root_cid.clone(),
        commit_bytes,
        limits,
        &mut total,
    )
    .map_err(|cause| CarDecodeError::Closure(Box::new(cause)))?;
    collect_mst_blocks(
        &store,
        commit.data(),
        &mut reachable,
        None,
        &mut std::collections::BTreeSet::new(),
        limits,
        &mut total,
    )
    .map_err(|cause| CarDecodeError::Closure(Box::new(cause)))?;
    let mut admitted = MemoryBlockStore::new();
    for (_, (cid, bytes)) in reachable {
        admitted
            .write_block(cid.clone(), bytes)
            .map_err(|cause| CarDecodeError::Store {
                operation: "import reachable write",
                cid,
                cause: Box::new(cause),
            })?;
    }
    Ok((admitted, commit, root_cid))
}

fn decode_repo_frames<R: Read>(
    reader: &mut R,
    total_bytes: usize,
    limits: ImportRepoLimits,
) -> Result<(MemoryBlockStore, Vec<Cid>), CarDecodeError> {
    if total_bytes > limits.max_total_bytes {
        return Err(CarDecodeError::LimitExceeded);
    }
    let mut consumed = 0usize;
    let header_len = read_stream_varint(reader, &mut consumed, total_bytes)?;
    if header_len > limits.max_block_bytes as u64 {
        return Err(CarDecodeError::LimitExceeded);
    }
    let header_len = usize::try_from(header_len).map_err(CarDecodeError::LengthOverflow)?;
    if header_len > total_bytes.saturating_sub(consumed) {
        return Err(CarDecodeError::InvalidCar(
            neco_car::CarError::UnexpectedEnd,
        ));
    }
    let mut header = Vec::new();
    header
        .try_reserve_exact(header_len)
        .map_err(|cause| CarDecodeError::Allocation {
            offset: consumed,
            requested: header_len,
            cause: Box::new(cause),
        })?;
    header.resize(header_len, 0);
    read_stream_exact(reader, &mut header, &mut consumed, total_bytes)?;
    let roots = decode_stream_header(&header)?;
    let roots = roots
        .iter()
        .map(|cid| binary_cid_to_core(cid).map_err(CarDecodeError::InvalidCid))
        .collect::<Result<Vec<_>, _>>()?;
    let mut store = MemoryBlockStore::new();
    let mut block_count = 0usize;
    while consumed < total_bytes {
        let section_len = read_stream_varint(reader, &mut consumed, total_bytes)?;
        if section_len == 0 {
            return Err(CarDecodeError::InvalidCar(neco_car::CarError::EmptySection));
        }
        if section_len > limits.max_block_bytes.saturating_add(128) as u64 {
            return Err(CarDecodeError::LimitExceeded);
        }
        let section_len = usize::try_from(section_len).map_err(CarDecodeError::LengthOverflow)?;
        if section_len > total_bytes.saturating_sub(consumed) {
            return Err(CarDecodeError::InvalidCar(
                neco_car::CarError::UnexpectedEnd,
            ));
        }
        let mut section = Vec::new();
        section
            .try_reserve_exact(section_len)
            .map_err(|cause| CarDecodeError::Allocation {
                offset: consumed,
                requested: section_len,
                cause: Box::new(cause),
            })?;
        section.resize(section_len, 0);
        read_stream_exact(reader, &mut section, &mut consumed, total_bytes)?;
        let (binary_cid, cid_len) = neco_cid::Cid::from_bytes(&section).map_err(|error| {
            CarDecodeError::InvalidCar(neco_car::CarError::InvalidBlockCid(error))
        })?;
        let data = section.get(cid_len..).ok_or(CarDecodeError::InvalidCar(
            neco_car::CarError::BlockLengthMismatch,
        ))?;
        if data.len() > limits.max_block_bytes {
            return Err(CarDecodeError::LimitExceeded);
        }
        block_count = block_count.saturating_add(1);
        if block_count > limits.max_block_count {
            return Err(CarDecodeError::LimitExceeded);
        }
        let cid = binary_cid_to_core(&binary_cid).map_err(CarDecodeError::InvalidCid)?;
        let actual = compute_cid(binary_cid.codec(), data).map_err(CarDecodeError::InvalidCid)?;
        if actual != binary_cid {
            return Err(CarDecodeError::BlockCidMismatch(cid));
        }
        match store
            .read_block(&cid)
            .map_err(|cause| CarDecodeError::Store {
                operation: "CAR duplicate read",
                cid: cid.clone(),
                cause: Box::new(cause),
            })? {
            Some(existing) if existing != data => return Err(CarDecodeError::DuplicateBlock(cid)),
            Some(_) => {}
            None => {
                store
                    .write_block(cid.clone(), data.to_vec())
                    .map_err(|cause| CarDecodeError::Store {
                        operation: "CAR block write",
                        cid,
                        cause: Box::new(cause),
                    })?;
            }
        }
    }
    let mut extra = [0u8; 1];
    if reader
        .read(&mut extra)
        .map_err(|cause| CarDecodeError::Io {
            operation: "CAR trailing read",
            offset: consumed,
            cause: Box::new(cause),
        })?
        != 0
    {
        return Err(CarDecodeError::LimitExceeded);
    }
    Ok((store, roots))
}

fn import_mst_limits(max_block_count: usize) -> MstVerifyLimits {
    MstVerifyLimits {
        max_blocks: max_block_count,
        max_edges: max_block_count.saturating_mul(4),
        max_depth: 128,
        max_revisits: max_block_count,
        ..MstVerifyLimits::default()
    }
}

fn read_stream_varint<R: Read>(
    reader: &mut R,
    consumed: &mut usize,
    total_bytes: usize,
) -> Result<u64, CarDecodeError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let mut byte = [0u8; 1];
        read_stream_exact(reader, &mut byte, consumed, total_bytes)?;
        value |= u64::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift >= 64 {
            return Err(CarDecodeError::InvalidCar(
                neco_car::CarError::VarintOverflow,
            ));
        }
    }
}

fn read_stream_exact<R: Read>(
    reader: &mut R,
    buffer: &mut [u8],
    consumed: &mut usize,
    total_bytes: usize,
) -> Result<(), CarDecodeError> {
    if consumed
        .checked_add(buffer.len())
        .is_none_or(|end| end > total_bytes)
    {
        return Err(CarDecodeError::InvalidCar(
            neco_car::CarError::UnexpectedEnd,
        ));
    }
    reader
        .read_exact(buffer)
        .map_err(|cause| CarDecodeError::Io {
            operation: "CAR frame read",
            offset: *consumed,
            cause: Box::new(cause),
        })?;
    *consumed += buffer.len();
    Ok(())
}

fn decode_stream_header(header: &[u8]) -> Result<Vec<neco_cid::Cid>, CarDecodeError> {
    let value = neco_cbor::decode_dag(header).map_err(|error| {
        CarDecodeError::InvalidCar(neco_car::CarError::InvalidHeader(error.kind().clone()))
    })?;
    let neco_cbor::CborValue::Map(entries) = value else {
        return Err(CarDecodeError::InvalidCar(neco_car::CarError::HeaderNotMap));
    };
    let field = |name: &str| {
        entries.iter().find_map(|(key, value)| match key {
            neco_cbor::CborValue::Text(key) if key == name => Some(value),
            _ => None,
        })
    };
    let version = field("version")
        .and_then(neco_cbor::CborValue::as_unsigned)
        .ok_or(CarDecodeError::InvalidCar(
            neco_car::CarError::MissingHeaderField("version"),
        ))?;
    if version != 1 {
        return Err(CarDecodeError::InvalidCar(
            neco_car::CarError::UnsupportedVersion(version),
        ));
    }
    let roots = field("roots")
        .ok_or(CarDecodeError::InvalidCar(
            neco_car::CarError::MissingHeaderField("roots"),
        ))?
        .as_array()
        .ok_or(CarDecodeError::InvalidCar(
            neco_car::CarError::RootsNotArray,
        ))?;
    roots
        .iter()
        .map(|value| {
            let (tag, value) = value.as_tag().ok_or(CarDecodeError::InvalidCar(
                neco_car::CarError::InvalidCidLink,
            ))?;
            let cid_bytes = value
                .as_bytes()
                .filter(|_| tag == 42)
                .and_then(|bytes| bytes.strip_prefix(&[0]))
                .ok_or(CarDecodeError::InvalidCar(
                    neco_car::CarError::InvalidCidLink,
                ))?;
            let (cid, consumed) = neco_cid::Cid::from_bytes(cid_bytes).map_err(|cause| {
                CarDecodeError::InvalidCar(neco_car::CarError::InvalidRootCid(cause))
            })?;
            if consumed != cid_bytes.len() {
                return Err(CarDecodeError::InvalidCar(
                    neco_car::CarError::InvalidCidLink,
                ));
            }
            Ok(cid)
        })
        .collect()
}

pub(crate) fn collect_mst_blocks(
    store: &dyn BlockStore,
    root: &Cid,
    blocks: &mut BTreeMap<String, (Cid, Vec<u8>)>,
    record_cids: Option<&std::collections::BTreeSet<String>>,
    visited: &mut std::collections::BTreeSet<String>,
    limits: ImportRepoLimits,
    total: &mut usize,
) -> Result<(), CarEncodeError> {
    if !visited.insert(root.as_str().to_owned()) {
        return Ok(());
    }

    let bytes = read_required_block(store, root)?;
    let node = DagCborMstDecoder
        .decode_node(&bytes)
        .map_err(CarEncodeError::MstTraversalFailed)?;
    insert_block(blocks, root.clone(), bytes, limits, total)?;

    if let Some(left) = node.left() {
        collect_mst_blocks(store, left, blocks, record_cids, visited, limits, total)?;
    }

    for entry in node.entries() {
        let record_cid = entry.value().clone();
        if record_cids.is_none_or(|selected| selected.contains(record_cid.as_str())) {
            let record_bytes = read_required_block(store, &record_cid)?;
            insert_block(blocks, record_cid, record_bytes, limits, total)?;
        }

        if let Some(tree) = entry.tree() {
            collect_mst_blocks(store, tree, blocks, record_cids, visited, limits, total)?;
        }
    }

    Ok(())
}

fn read_required_block(store: &dyn BlockStore, cid: &Cid) -> Result<Vec<u8>, CarEncodeError> {
    let bytes = store
        .read_block(cid)
        .map_err(|cause| CarEncodeError::Store {
            operation: "CAR source read",
            cid: cid.clone(),
            cause: Box::new(cause),
        })?
        .ok_or_else(|| CarEncodeError::BlockNotFound(cid.clone()))?;
    crate::cid_bridge::verify_block(cid, &bytes).map_err(CarEncodeError::InvalidCid)?;
    Ok(bytes)
}

fn insert_block(
    blocks: &mut BTreeMap<String, (Cid, Vec<u8>)>,
    cid: Cid,
    bytes: Vec<u8>,
    limits: ImportRepoLimits,
    total: &mut usize,
) -> Result<(), CarEncodeError> {
    if blocks.contains_key(cid.as_str()) {
        return Ok(());
    }
    let next = total
        .checked_add(bytes.len())
        .ok_or(CarEncodeError::LimitExceeded)?;
    if bytes.len() > limits.max_block_bytes
        || blocks.len() >= limits.max_block_count
        || next > limits.max_total_bytes
    {
        return Err(CarEncodeError::LimitExceeded);
    }
    *total = next;
    blocks.insert(cid.as_str().to_owned(), (cid, bytes));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{build_diff_car, export_repo, import_repo, CarArchive};
    use crate::blockstore::{BlockStore, MemoryBlockStore};
    use crate::commit_data::CommitData;
    use crate::commit_verify::{verify_commit_signature, SigningKey};
    use crate::dag_cbor_mst::DagCborMstDecoder;
    use crate::mst_verify::verify_mst_integrity;
    use crate::mutation::{MutationBatch, RepoWrite};
    use crate::record::RecordLocator;
    use neco_atproto_core::{Cid, Nsid, RecordKey};

    fn publish(
        store: &mut MemoryBlockStore,
        prepared: crate::PreparedRepositoryMutation,
    ) -> (CommitData, Cid) {
        let publication = prepared.into_publication();
        for (cid, bytes) in publication.staged_blocks() {
            store
                .write_block(cid.clone(), bytes.clone())
                .expect("publish block");
        }
        (
            publication.signed_commit().clone(),
            publication.signed_commit_cid().clone(),
        )
    }

    fn cid_for_record(seed: &[u8]) -> Cid {
        Cid::new(
            neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &record_bytes(seed))
                .unwrap()
                .to_multibase(neco_cid::Base::Base32Lower),
        )
        .unwrap()
    }

    fn locator(collection: &str, record_key: &str) -> RecordLocator {
        RecordLocator::new(
            neco_atproto_core::Did::new("did:plc:alice123").expect("repo"),
            Nsid::new(collection).expect("collection"),
            RecordKey::new(record_key).expect("record key"),
        )
    }

    fn build_repo() -> (
        MemoryBlockStore,
        crate::CommitData,
        Cid,
        neco_secp::PublicKey,
    ) {
        let secret = neco_secp::SecretKey::from_bytes([11; 32]).expect("secret");
        let signer = crate::commit_sign::SecpCommitSigner::new(secret);
        let public = signer.public_key().expect("public");
        let did = "did:plc:alice123";
        let post_1 = locator("app.bsky.feed.post", "3k7c4o5j7z2");
        let post_2 = locator("app.bsky.feed.post", "3k7c4o5j7z3");
        let post_3 = locator("app.bsky.feed.post", "3k7c4o5j7z4");
        let mut store = MemoryBlockStore::new();
        let record_1 = cid_for_record(b"car-export-post-1");
        let record_2 = cid_for_record(b"car-export-post-2");
        let record_3 = cid_for_record(b"car-export-post-3");
        let record_3_updated = cid_for_record(b"car-export-post-3-updated");
        store
            .write_block(record_1.clone(), record_bytes(b"car-export-post-1"))
            .expect("store record 1");
        store
            .write_block(record_2.clone(), record_bytes(b"car-export-post-2"))
            .expect("store record 2");
        store
            .write_block(record_3.clone(), record_bytes(b"car-export-post-3"))
            .expect("store record 3");
        store
            .write_block(
                record_3_updated.clone(),
                record_bytes(b"car-export-post-3-updated"),
            )
            .expect("store updated record");
        let batch = MutationBatch::new(
            vec![
                RepoWrite::create(post_1, record_1, None),
                RepoWrite::create(post_2.clone(), record_2, None),
                RepoWrite::create(post_3.clone(), record_3, None),
                RepoWrite::delete(post_2, crate::mutation::RecordCas::Any, None),
                RepoWrite::put(
                    post_3,
                    record_3_updated,
                    crate::mutation::RecordCas::Any,
                    None,
                ),
            ],
            None,
        );
        let prepared = batch
            .apply(
                &store,
                &signer,
                None,
                did,
                &neco_atproto_core::Tid::next(None, 1, 0).unwrap(),
            )
            .expect("apply");
        let (commit, commit_cid) = publish(&mut store, prepared);

        (store, commit, commit_cid, public)
    }

    fn build_repo_history() -> (
        MemoryBlockStore,
        CommitData,
        Cid,
        CommitData,
        Cid,
        neco_secp::PublicKey,
    ) {
        let secret = neco_secp::SecretKey::from_bytes([21; 32]).expect("secret");
        let signer = crate::commit_sign::SecpCommitSigner::new(secret);
        let public = signer.public_key().expect("public");
        let did = "did:plc:alice123";
        let post_1 = locator("app.bsky.feed.post", "3k7c4o5j7z2");
        let post_2 = locator("app.bsky.feed.post", "3k7c4o5j7z3");
        let mut store = MemoryBlockStore::new();
        let record_1 = cid_for_record(b"diff-car-post-1");
        let record_2 = cid_for_record(b"diff-car-post-2");
        let record_2_updated = cid_for_record(b"diff-car-post-2-updated");
        store
            .write_block(record_1.clone(), record_bytes(b"diff-car-post-1"))
            .expect("store record 1");
        store
            .write_block(record_2.clone(), record_bytes(b"diff-car-post-2"))
            .expect("store record 2");
        store
            .write_block(
                record_2_updated.clone(),
                record_bytes(b"diff-car-post-2-updated"),
            )
            .expect("store updated record");

        let first_batch = MutationBatch::new(
            vec![
                RepoWrite::create(post_1, record_1, None),
                RepoWrite::create(post_2.clone(), record_2, None),
            ],
            None,
        );
        let prepared = first_batch
            .apply(
                &store,
                &signer,
                None,
                did,
                &neco_atproto_core::Tid::next(None, 1, 0).unwrap(),
            )
            .expect("apply first");
        let (first_commit, first_commit_cid) = publish(&mut store, prepared);

        let second_batch = MutationBatch::new(
            vec![RepoWrite::put(
                post_2,
                record_2_updated,
                crate::mutation::RecordCas::Any,
                Some(first_commit_cid.clone()),
            )],
            Some(first_commit_cid.clone()),
        );
        let prepared = second_batch
            .apply(
                &store,
                &signer,
                Some((&first_commit_cid, &first_commit)),
                did,
                &neco_atproto_core::Tid::next(Some(first_commit.rev()), 2, 0).unwrap(),
            )
            .expect("apply second");
        let (second_commit, second_commit_cid) = publish(&mut store, prepared);

        (
            store,
            first_commit,
            first_commit_cid,
            second_commit,
            second_commit_cid,
            public,
        )
    }

    #[test]
    fn export_then_import_roundtrips_repo_and_verifies_mst() {
        let (store, commit, commit_cid, public) = build_repo();

        let car_bytes = export_repo(&store, &commit_cid).expect("export repo");
        let (imported_store, imported_commit, imported_root) =
            import_repo(&car_bytes).expect("import repo");

        assert_eq!(imported_root, commit_cid);
        assert_eq!(imported_commit, commit);
        let key = SigningKey::new(
            neco_atproto_identity::KeyAlgorithm::Secp256k1,
            &public.to_sec1_bytes(),
        )
        .expect("key");
        verify_commit_signature(&imported_commit, &key).expect("verify commit");
        verify_mst_integrity(&imported_store, &DagCborMstDecoder, imported_commit.data())
            .expect("verify mst");
    }

    #[test]
    fn export_repo_is_deterministic_for_same_input() {
        let (store, _commit, commit_cid, _public) = build_repo();

        let first = export_repo(&store, &commit_cid).expect("first export");
        let second = export_repo(&store, &commit_cid).expect("second export");

        assert_eq!(first, second);
    }

    #[test]
    fn build_diff_car_initial_commit_roundtrips_repo() {
        let (store, first_commit, first_commit_cid, _second_commit, _second_commit_cid, public) =
            build_repo_history();

        let car_bytes = build_diff_car(&store, None, &first_commit_cid).expect("build diff car");
        let (imported_store, imported_commit, imported_root) =
            import_repo(&car_bytes).expect("import repo");

        assert_eq!(imported_root, first_commit_cid);
        assert_eq!(imported_commit, first_commit);
        let key = SigningKey::new(
            neco_atproto_identity::KeyAlgorithm::Secp256k1,
            &public.to_sec1_bytes(),
        )
        .expect("key");
        verify_commit_signature(&imported_commit, &key).expect("verify commit");
        verify_mst_integrity(&imported_store, &DagCborMstDecoder, imported_commit.data())
            .expect("verify mst");
    }

    #[test]
    fn build_diff_car_second_commit_roundtrips_against_previous_store() {
        let (store, first_commit, first_commit_cid, second_commit, second_commit_cid, public) =
            build_repo_history();
        let first_car = build_diff_car(&store, None, &first_commit_cid).expect("first diff car");
        let (mut previous_store, imported_first_commit, imported_first_root) =
            import_repo(&first_car).expect("import first repo");
        let second_car =
            build_diff_car(&store, Some(&first_commit_cid), &second_commit_cid).expect("diff car");
        let archive = CarArchive::from_bytes(&second_car).expect("parse second diff");

        assert_eq!(imported_first_root, first_commit_cid);
        assert_eq!(imported_first_commit, first_commit);

        for (cid, bytes) in archive.blockstore().iter() {
            previous_store
                .write_block(cid.clone(), bytes.to_vec())
                .expect("apply diff block");
        }

        let commit_bytes = previous_store
            .read_block(&second_commit_cid)
            .expect("read second commit")
            .expect("second commit block");
        let imported_commit = CommitData::decode(&commit_bytes).expect("decode second commit");

        assert_eq!(archive.roots(), &[second_commit_cid]);
        assert_eq!(imported_commit, second_commit);
        let key = SigningKey::new(
            neco_atproto_identity::KeyAlgorithm::Secp256k1,
            &public.to_sec1_bytes(),
        )
        .expect("key");
        verify_commit_signature(&imported_commit, &key).expect("verify second commit");
        verify_mst_integrity(&previous_store, &DagCborMstDecoder, imported_commit.data())
            .expect("verify reconstructed mst");
    }

    fn record_bytes(seed: &[u8]) -> Vec<u8> {
        neco_cbor::encode_dag(&neco_cbor::CborValue::Map(vec![
            (
                neco_cbor::CborValue::Text("$type".into()),
                neco_cbor::CborValue::Text("app.bsky.feed.post".into()),
            ),
            (
                neco_cbor::CborValue::Text("payload".into()),
                neco_cbor::CborValue::Bytes(seed.to_vec()),
            ),
        ]))
        .unwrap()
    }
}

#[derive(Debug)]
pub enum DiffInversionError {
    Car(Box<CarDecodeError>),
    Mst(MstError),
    Path(crate::record::RepositoryPathError),
    Cid(CidBridgeError),
    DuplicatePath(String),
    Revision {
        previous: neco_atproto_core::Tid,
        current: neco_atproto_core::Tid,
    },
    Operation {
        path: String,
        expected: Option<Cid>,
        actual: Option<Cid>,
    },
    MissingRecord(Cid),
    Record {
        path: String,
        cause: Box<crate::record::RecordAdmissionError>,
    },
    RootMismatch {
        expected: Cid,
        actual: Cid,
    },
}

impl fmt::Display for DiffInversionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invert repository diff: {self:?}")
    }
}

impl std::error::Error for DiffInversionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Car(cause) => Some(cause.as_ref()),
            Self::Mst(cause) => Some(cause),
            Self::Path(cause) => Some(cause),
            Self::Cid(cause) => Some(cause),
            Self::Record { cause, .. } => Some(cause.as_ref()),
            _ => None,
        }
    }
}

pub fn invert_diff_car(
    bytes: &[u8],
    previous_data: &Cid,
    previous_revision: &neco_atproto_core::Tid,
    operations: &[crate::commit_manager::RepoOp],
    limits: ImportRepoLimits,
) -> Result<Cid, DiffInversionError> {
    let (store, roots) = decode_repo_frames(&mut std::io::Cursor::new(bytes), bytes.len(), limits)
        .map_err(|cause| DiffInversionError::Car(Box::new(cause)))?;
    let cid = roots
        .first()
        .ok_or_else(|| DiffInversionError::Car(Box::new(CarDecodeError::MissingCarRoot)))?;
    crate::cid_bridge::repository_cid(cid).map_err(DiffInversionError::Cid)?;
    crate::cid_bridge::repository_cid(previous_data).map_err(DiffInversionError::Cid)?;
    let commit_bytes = store
        .read_block(cid)
        .map_err(|cause| {
            DiffInversionError::Car(Box::new(CarDecodeError::Store {
                operation: "invert commit read",
                cid: cid.clone(),
                cause: Box::new(cause),
            }))
        })?
        .ok_or_else(|| {
            DiffInversionError::Car(Box::new(CarDecodeError::MissingRoot(cid.clone())))
        })?;
    let commit = CommitData::decode(&commit_bytes).map_err(|cause| {
        DiffInversionError::Car(Box::new(CarDecodeError::CommitDecodeFailed(cause)))
    })?;
    if commit.rev().as_str() <= previous_revision.as_str() {
        return Err(DiffInversionError::Revision {
            previous: previous_revision.clone(),
            current: commit.rev().clone(),
        });
    }
    let mst_limits = MstVerifyLimits {
        max_blocks: limits.max_block_count,
        max_entries: limits.max_block_count,
        max_bytes: limits.max_total_bytes,
        max_node_bytes: limits.max_block_bytes,
        ..Default::default()
    };
    let mut records = MstWalker::new(&store, &DagCborMstDecoder)
        .with_limits(mst_limits)
        .verified_map(commit.data())
        .map_err(DiffInversionError::Mst)?;
    let mut paths = std::collections::BTreeSet::new();
    for operation in operations {
        let (path, current, previous) = match operation {
            crate::commit_manager::RepoOp::Create { path, cid } => (path, Some(cid), None),
            crate::commit_manager::RepoOp::Update {
                path,
                cid,
                prev_cid,
            } => (path, Some(cid), Some(prev_cid)),
            crate::commit_manager::RepoOp::Delete { path, prev_cid } => {
                (path, None, Some(prev_cid))
            }
        };
        crate::record::RepositoryPath::parse(path).map_err(DiffInversionError::Path)?;
        if !paths.insert(path.clone()) {
            return Err(DiffInversionError::DuplicatePath(path.clone()));
        }
        let actual = records.get(path);
        if actual != current {
            return Err(DiffInversionError::Operation {
                path: path.clone(),
                expected: current.cloned(),
                actual: actual.cloned(),
            });
        }
        if let Some(cid) = current {
            let record = store
                .read_block(cid)
                .map_err(|cause| {
                    DiffInversionError::Car(Box::new(CarDecodeError::Store {
                        operation: "invert new record read",
                        cid: cid.clone(),
                        cause: Box::new(cause),
                    }))
                })?
                .ok_or_else(|| DiffInversionError::MissingRecord(cid.clone()))?;
            crate::record::admit_record(cid, &record).map_err(|cause| {
                DiffInversionError::Record {
                    path: path.clone(),
                    cause: Box::new(cause),
                }
            })?;
        }
        match previous {
            Some(cid) => {
                records.insert(path.clone(), cid.clone());
            }
            None => {
                records.remove(path);
            }
        }
    }
    let mut candidate = crate::blockstore::CandidateBlockStore::new(&store);
    let restored = crate::mst_write::MstWriter::new(&mut candidate)
        .with_limits(mst_limits)
        .build_map(&records)
        .map_err(DiffInversionError::Mst)?;
    if restored != *previous_data {
        return Err(DiffInversionError::RootMismatch {
            expected: previous_data.clone(),
            actual: restored,
        });
    }
    Ok(restored)
}

#[cfg(test)]
mod source_chain_tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn record_proof_error_source_chains_to_all_wrapped_causes() {
        let decode_err = RecordProofError::CarDecode(CarDecodeError::InvalidCar(
            neco_car::CarError::UnexpectedEnd,
        ));
        let hop1 = decode_err.source().expect("CarDecodeError source");
        assert!(hop1.downcast_ref::<CarDecodeError>().is_some());
        let hop2 = hop1.source().expect("CarError source");
        assert!(hop2.downcast_ref::<neco_car::CarError>().is_some());

        let encode_err = RecordProofError::CarEncode(CarEncodeError::WriteFailed(
            neco_car::CarError::UnexpectedEnd,
        ));
        let hop1 = encode_err.source().expect("CarEncodeError source");
        assert!(hop1.downcast_ref::<CarEncodeError>().is_some());
        let hop2 = hop1.source().expect("CarError source");
        assert!(hop2.downcast_ref::<neco_car::CarError>().is_some());

        let sig_err = RecordProofError::CommitSignature(CommitVerifyError::Verification(
            neco_atproto_identity::DidKeyVerifyFailure::SignatureMismatch {
                algorithm: neco_atproto_identity::KeyAlgorithm::Secp256k1,
            },
        ));
        assert!(sig_err
            .source()
            .and_then(|e| e.downcast_ref::<CommitVerifyError>())
            .is_some());

        let mst_err = RecordProofError::Mst(MstError::LimitExceeded);
        assert!(mst_err
            .source()
            .and_then(|e| e.downcast_ref::<MstError>())
            .is_some());

        let path_err =
            RecordProofError::Path(crate::record::RepositoryPath::parse("invalid").unwrap_err());
        assert!(path_err
            .source()
            .and_then(|e| e.downcast_ref::<crate::record::RepositoryPathError>())
            .is_some());
    }
}
