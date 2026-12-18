//! Minimal MST traversal helpers for read-only repo inspection.

use crate::blockstore::BlockStore;
use crate::cid_bridge::CidBridgeError;
use neco_atproto_core::Cid;
use neco_cbor::DecodeError;
use neco_sha2::{Sha256, Sha256Error};

use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MstError {
    MissingBlock(Cid),
    BlockNotFound(Cid),
    BlockStoreFailed,
    InvalidDagCbor(DecodeError),
    EncodeFailed(neco_cbor::EncodeError),
    InvalidStructure,
    UnsortedKeys,
    InvalidPrefixLength,
    InvalidUtf8(std::str::Utf8Error),
    KeyNotFound(String),
    InvalidCid(CidBridgeError),
    KeyHash(Sha256Error),
    LimitExceeded,
    Verification(Box<crate::mst_verify::MstVerifyError>),
    NonCanonicalNode,
    Store {
        operation: &'static str,
        cid: Cid,
        cause: Box<crate::blockstore::BlockStoreError>,
    },
}

impl fmt::Display for MstError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingBlock(cid) => write!(f, "missing block: {}", cid.as_str()),
            Self::BlockNotFound(cid) => write!(f, "block not found: {}", cid.as_str()),
            Self::BlockStoreFailed => f.write_str("block store operation failed"),
            Self::InvalidDagCbor(e) => write!(f, "invalid DAG-CBOR: {e}"),
            Self::EncodeFailed(e) => write!(f, "failed to encode DAG-CBOR: {e}"),
            Self::InvalidStructure => f.write_str("invalid MST node structure"),
            Self::UnsortedKeys => f.write_str("MST entries are not sorted"),
            Self::InvalidPrefixLength => f.write_str("invalid shared prefix length"),
            Self::InvalidUtf8(e) => write!(f, "MST key is not valid UTF-8: {e}"),
            Self::KeyNotFound(key) => write!(f, "MST key not found: {key}"),
            Self::InvalidCid(e) => write!(f, "invalid CID in MST: {e}"),
            Self::KeyHash(e) => write!(f, "MST key hash failed: {e}"),
            Self::LimitExceeded => f.write_str("MST traversal limit exceeded"),
            Self::Verification(cause) => write!(f, "MST verification: {cause}"),
            Self::NonCanonicalNode => f.write_str("MST node encoding is not deterministic"),
            Self::Store {
                operation,
                cid,
                cause,
            } => write!(f, "{operation} {}: {cause}", cid.as_str()),
        }
    }
}

impl std::error::Error for MstError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Verification(cause) => Some(cause.as_ref()),
            Self::Store { cause, .. } => Some(cause.as_ref()),
            Self::InvalidDagCbor(cause) => Some(cause),
            Self::EncodeFailed(cause) => Some(cause),
            Self::InvalidCid(cause) => Some(cause),
            Self::KeyHash(cause) => Some(cause),
            Self::InvalidUtf8(cause) => Some(cause),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MstNodeEntry {
    key: String,
    value: Cid,
    tree: Option<Cid>,
}

impl MstNodeEntry {
    pub fn new(key: String, value: Cid, tree: Option<Cid>) -> Self {
        Self { key, value, tree }
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn value(&self) -> &Cid {
        &self.value
    }

    pub fn tree(&self) -> Option<&Cid> {
        self.tree.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MstNode {
    left: Option<Cid>,
    entries: Vec<MstNodeEntry>,
}

impl MstNode {
    pub fn new(left: Option<Cid>, entries: Vec<MstNodeEntry>) -> Self {
        Self { left, entries }
    }

    pub fn left(&self) -> Option<&Cid> {
        self.left.as_ref()
    }

    pub fn entries(&self) -> &[MstNodeEntry] {
        &self.entries
    }
}

pub trait MstNodeDecoder {
    fn decode_node(&self, bytes: &[u8]) -> Result<MstNode, MstError>;
}

pub fn compute_key_depth(key: &str) -> Result<usize, MstError> {
    let hash = Sha256::digest(key.as_bytes()).map_err(MstError::KeyHash)?;
    let mut depth = 0;

    for byte in hash {
        if byte >= 64 {
            break;
        }
        depth += 1;
        if byte >= 16 {
            break;
        }
        depth += 1;
        if byte >= 4 {
            break;
        }
        depth += 1;
        if byte != 0 {
            break;
        }
        depth += 1;
    }

    Ok(depth)
}

pub struct MstWalker<'a, S: ?Sized, D: ?Sized> {
    store: &'a S,
    decoder: &'a D,
    limits: crate::mst_verify::MstVerifyLimits,
}

impl<'a, S: BlockStore + ?Sized, D: MstNodeDecoder + ?Sized> MstWalker<'a, S, D> {
    pub fn new(store: &'a S, decoder: &'a D) -> Self {
        Self {
            store,
            decoder,
            limits: crate::mst_verify::MstVerifyLimits::default(),
        }
    }

    pub fn with_limits(mut self, limits: crate::mst_verify::MstVerifyLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn verified_map(
        &self,
        root: &Cid,
    ) -> Result<std::collections::BTreeMap<String, Cid>, MstError> {
        crate::mst_verify::verified_mst_map_bounded(self.store, self.decoder, root, self.limits)
            .map_err(|cause| MstError::Verification(Box::new(cause)))
    }

    pub fn find(&self, root: &Cid, key: &str) -> Result<Option<Cid>, MstError> {
        Ok(self.verified_map(root)?.get(key).cloned())
    }

    pub fn list_by_prefix(
        &self,
        root: &Cid,
        prefix: &str,
        cursor: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<(String, Cid)>, MstError> {
        Ok(self
            .verified_map(root)?
            .into_iter()
            .filter(|(key, _)| {
                key.starts_with(prefix) && cursor.is_none_or(|cursor| key.as_str() > cursor)
            })
            .take(limit.unwrap_or(usize::MAX))
            .collect())
    }
}
