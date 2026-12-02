use crate::blockstore::BlockStore;
use crate::cid_bridge::{binary_cid_to_core, compute_cid, core_cid_to_binary, CidBridgeError};
use crate::mst::{compute_key_depth, MstError, MstNode, MstNodeDecoder};
use core::fmt;
use neco_atproto_core::Cid;
use neco_cid::Codec;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MstVerifyLimits {
    pub max_blocks: usize,
    pub max_edges: usize,
    pub max_depth: usize,
    pub max_revisits: usize,
    pub max_entries: usize,
    pub max_bytes: usize,
    pub max_node_bytes: usize,
}

impl Default for MstVerifyLimits {
    fn default() -> Self {
        Self {
            max_blocks: 1_000_000,
            max_edges: 2_000_000,
            max_depth: 128,
            max_revisits: 1_000_000,
            max_entries: 1_000_000,
            max_bytes: 256 * 1024 * 1024,
            max_node_bytes: 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MstVerifyBudget {
    Blocks,
    Edges,
    Depth,
    Revisits,
    Entries,
    Bytes,
    NodeBytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MstVerifyError {
    Mst(MstError),
    CidMismatch {
        expected: Cid,
        actual: Cid,
    },
    DepthMismatch {
        key: String,
        expected: usize,
        actual: usize,
    },
    EmptyNonRootNode,
    BlockStoreFailed,
    Store {
        cid: Cid,
        cause: Box<crate::blockstore::BlockStoreError>,
    },
    KeyRange {
        cid: Cid,
        key: String,
        lower: Option<String>,
        upper: Option<String>,
    },
    CidBridgeError(CidBridgeError),
    BudgetExceeded(MstVerifyBudget),
    Cycle,
}

impl fmt::Display for MstVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mst(error) => write!(f, "{error}"),
            Self::CidMismatch { expected, actual } => write!(
                f,
                "MST block CID mismatch: expected {}, actual {}",
                expected.as_str(),
                actual.as_str()
            ),
            Self::DepthMismatch {
                key,
                expected,
                actual,
            } => write!(
                f,
                "MST key depth mismatch for {key}: expected {expected}, actual {actual}"
            ),
            Self::EmptyNonRootNode => f.write_str("empty MST node found in non-root position"),
            Self::BlockStoreFailed => f.write_str("failed to read MST block from block store"),
            Self::Store { cid, cause } => write!(f, "verify MST read {}: {cause}", cid.as_str()),
            Self::KeyRange {
                cid,
                key,
                lower,
                upper,
            } => write!(
                f,
                "verify MST {} key {key} outside {lower:?}..{upper:?}",
                cid.as_str()
            ),
            Self::CidBridgeError(error) => write!(f, "CID bridge error: {error}"),
            Self::BudgetExceeded(budget) => write!(f, "MST {budget:?} budget exceeded"),
            Self::Cycle => f.write_str("MST child graph contains a cycle"),
        }
    }
}

impl std::error::Error for MstVerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Mst(cause) => Some(cause),
            Self::Store { cause, .. } => Some(cause.as_ref()),
            Self::CidBridgeError(cause) => Some(cause),
            _ => None,
        }
    }
}

pub fn verify_mst_integrity<S: BlockStore + ?Sized, D: MstNodeDecoder + ?Sized>(
    store: &S,
    decoder: &D,
    root: &Cid,
) -> Result<(), MstVerifyError> {
    verify_mst_integrity_bounded(store, decoder, root, MstVerifyLimits::default())
}

pub fn verify_mst_integrity_bounded<S: BlockStore + ?Sized, D: MstNodeDecoder + ?Sized>(
    store: &S,
    decoder: &D,
    root: &Cid,
    limits: MstVerifyLimits,
) -> Result<(), MstVerifyError> {
    verified_mst_map_bounded(store, decoder, root, limits).map(|_| ())
}

pub fn verified_mst_map_bounded<S: BlockStore + ?Sized, D: MstNodeDecoder + ?Sized>(
    store: &S,
    decoder: &D,
    root: &Cid,
    limits: MstVerifyLimits,
) -> Result<BTreeMap<String, Cid>, MstVerifyError> {
    let mut verification = MstVerification {
        store,
        decoder,
        limits,
        blocks: 0,
        edges: 0,
        revisits: 0,
        entries: 0,
        bytes: 0,
        visiting: BTreeSet::new(),
        verified: BTreeMap::new(),
        records: BTreeMap::new(),
    };
    verification.verify_node(root, None, true, 1, None, None)?;
    Ok(verification.records)
}

struct MstVerification<'a, S: ?Sized, D: ?Sized> {
    store: &'a S,
    decoder: &'a D,
    limits: MstVerifyLimits,
    blocks: usize,
    edges: usize,
    revisits: usize,
    entries: usize,
    bytes: usize,
    visiting: BTreeSet<String>,
    verified: BTreeMap<String, usize>,
    records: BTreeMap<String, Cid>,
}

impl<S: BlockStore + ?Sized, D: MstNodeDecoder + ?Sized> MstVerification<'_, S, D> {
    fn verify_node(
        &mut self,
        cid: &Cid,
        expected_depth: Option<usize>,
        is_root: bool,
        traversal_depth: usize,
        lower: Option<&str>,
        upper: Option<&str>,
    ) -> Result<usize, MstVerifyError> {
        if traversal_depth > self.limits.max_depth {
            return Err(MstVerifyError::BudgetExceeded(MstVerifyBudget::Depth));
        }
        if let Some(actual_depth) = self.verified.get(cid.as_str()).copied() {
            self.revisits = self.revisits.saturating_add(1);
            if self.revisits > self.limits.max_revisits {
                return Err(MstVerifyError::BudgetExceeded(MstVerifyBudget::Revisits));
            }
            if expected_depth.is_some_and(|expected| expected != actual_depth) {
                return Err(MstVerifyError::Mst(MstError::InvalidStructure));
            }
        }
        if !self.visiting.insert(cid.as_str().to_owned()) {
            return Err(MstVerifyError::Cycle);
        }
        self.blocks = self.blocks.saturating_add(1);
        if self.blocks > self.limits.max_blocks {
            return Err(MstVerifyError::BudgetExceeded(MstVerifyBudget::Blocks));
        }
        let result =
            self.verify_unvisited_node(cid, expected_depth, is_root, traversal_depth, lower, upper);
        self.visiting.remove(cid.as_str());
        if let Ok(actual_depth) = result {
            self.verified.insert(cid.as_str().to_owned(), actual_depth);
        }
        result
    }

    fn verify_unvisited_node(
        &mut self,
        cid: &Cid,
        expected_depth: Option<usize>,
        is_root: bool,
        traversal_depth: usize,
        lower: Option<&str>,
        upper: Option<&str>,
    ) -> Result<usize, MstVerifyError> {
        let bytes = self
            .store
            .read_block(cid)
            .map_err(|cause| MstVerifyError::Store {
                cid: cid.clone(),
                cause: Box::new(cause),
            })?
            .ok_or_else(|| MstVerifyError::Mst(MstError::MissingBlock(cid.clone())))?;
        verify_block_cid(cid, &bytes)?;
        if bytes.len() > self.limits.max_node_bytes {
            return Err(MstVerifyError::BudgetExceeded(MstVerifyBudget::NodeBytes));
        }
        self.bytes = self.bytes.saturating_add(bytes.len());
        if self.bytes > self.limits.max_bytes {
            return Err(MstVerifyError::BudgetExceeded(MstVerifyBudget::Bytes));
        }
        let node = self
            .decoder
            .decode_node(&bytes)
            .map_err(MstVerifyError::Mst)?;
        self.entries = self.entries.saturating_add(node.entries().len());
        if self.entries > self.limits.max_entries {
            return Err(MstVerifyError::BudgetExceeded(MstVerifyBudget::Entries));
        }
        for entry in node.entries() {
            if entry.key().is_empty()
                || lower.is_some_and(|bound| entry.key() <= bound)
                || upper.is_some_and(|bound| entry.key() >= bound)
            {
                return Err(MstVerifyError::KeyRange {
                    cid: cid.clone(),
                    key: entry.key().to_owned(),
                    lower: lower.map(str::to_owned),
                    upper: upper.map(str::to_owned),
                });
            }
            if self
                .records
                .insert(entry.key().to_owned(), entry.value().clone())
                .is_some()
            {
                return Err(MstVerifyError::Mst(MstError::InvalidStructure));
            }
        }

        if node.entries().is_empty() && node.left().is_none() && !is_root {
            return Err(MstVerifyError::EmptyNonRootNode);
        }
        if is_root && node.entries().is_empty() && node.left().is_some() {
            return Err(MstVerifyError::Mst(MstError::InvalidStructure));
        }

        let inferred_depth = match node.entries().first() {
            Some(entry) => compute_key_depth(entry.key()).map_err(MstVerifyError::Mst)?,
            None => expected_depth.unwrap_or(0),
        };
        let actual_depth = expected_depth.unwrap_or(inferred_depth);

        if node.entries().is_empty() && inferred_depth != actual_depth {
            return Err(MstVerifyError::Mst(MstError::InvalidStructure));
        }

        verify_node_entries(&node, actual_depth)?;

        if let Some(left) = node.left() {
            let child_depth = actual_depth
                .checked_sub(1)
                .ok_or(MstVerifyError::Mst(MstError::InvalidStructure))?;
            self.verify_child(
                left,
                Some(child_depth),
                traversal_depth,
                lower,
                node.entries().first().map(|entry| entry.key()).or(upper),
            )?;
        }

        for (index, entry) in node.entries().iter().enumerate() {
            if let Some(tree) = entry.tree() {
                let child_depth = actual_depth
                    .checked_sub(1)
                    .ok_or(MstVerifyError::Mst(MstError::InvalidStructure))?;
                self.verify_child(
                    tree,
                    Some(child_depth),
                    traversal_depth,
                    Some(entry.key()),
                    node.entries()
                        .get(index + 1)
                        .map(|entry| entry.key())
                        .or(upper),
                )?;
            }
        }

        Ok(actual_depth)
    }

    fn verify_child(
        &mut self,
        cid: &Cid,
        expected_depth: Option<usize>,
        parent_traversal_depth: usize,
        lower: Option<&str>,
        upper: Option<&str>,
    ) -> Result<usize, MstVerifyError> {
        self.edges = self.edges.saturating_add(1);
        if self.edges > self.limits.max_edges {
            return Err(MstVerifyError::BudgetExceeded(MstVerifyBudget::Edges));
        }
        self.verify_node(
            cid,
            expected_depth,
            false,
            parent_traversal_depth.saturating_add(1),
            lower,
            upper,
        )
    }
}

fn verify_block_cid(expected: &Cid, bytes: &[u8]) -> Result<(), MstVerifyError> {
    let expected_binary = core_cid_to_binary(expected).map_err(MstVerifyError::CidBridgeError)?;
    let actual_binary =
        compute_cid(Codec::DagCbor, bytes).map_err(MstVerifyError::CidBridgeError)?;

    if expected_binary == actual_binary {
        return Ok(());
    }

    let actual = binary_cid_to_core(&actual_binary).map_err(MstVerifyError::CidBridgeError)?;
    Err(MstVerifyError::CidMismatch {
        expected: expected.clone(),
        actual,
    })
}

fn verify_node_entries(node: &MstNode, actual_depth: usize) -> Result<(), MstVerifyError> {
    for entry in node.entries() {
        let expected_depth = compute_key_depth(entry.key()).map_err(MstVerifyError::Mst)?;
        if expected_depth != actual_depth {
            return Err(MstVerifyError::DepthMismatch {
                key: entry.key().to_owned(),
                expected: expected_depth,
                actual: actual_depth,
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockstore::{BlockStore, MemoryBlockStore};
    use crate::mst::{compute_key_depth, MstNodeEntry};
    use std::cell::RefCell;

    struct CountingDecoder {
        nodes: BTreeMap<u8, MstNode>,
        decodes: RefCell<BTreeMap<u8, usize>>,
    }

    impl MstNodeDecoder for CountingDecoder {
        fn decode_node(&self, bytes: &[u8]) -> Result<MstNode, MstError> {
            let [tag] = bytes else {
                return Err(MstError::InvalidStructure);
            };
            self.decodes
                .borrow_mut()
                .entry(*tag)
                .and_modify(|count| *count += 1)
                .or_insert(1);
            self.nodes
                .get(tag)
                .cloned()
                .ok_or(MstError::InvalidStructure)
        }
    }

    fn key_with_depth(depth: usize, suffix: usize) -> String {
        (0..100_000)
            .map(|candidate| format!("app.test.record/{suffix}-{candidate}"))
            .find(|key| compute_key_depth(key).expect("key depth") == depth)
            .expect("key depth")
    }

    fn cid(bytes: &[u8]) -> Cid {
        Cid::new(
            neco_cid::Cid::compute(Codec::DagCbor, bytes)
                .expect("CID")
                .to_multibase(neco_cid::Base::Base32Lower),
        )
        .expect("CID")
    }

    #[test]
    fn bounded_verifier_rejects_shared_subtree_outside_each_parent_range() {
        let root_cid = cid(&[1]);
        let value_cid = cid(&[3]);
        let node_cids = (1u8..=5).map(|tag| cid(&[tag])).collect::<Vec<_>>();
        let mut nodes = BTreeMap::new();
        for depth in (0..=4).rev() {
            let tag = u8::try_from(5 - depth).expect("tag");
            let tree = (depth > 0).then(|| node_cids[usize::from(tag)].clone());
            let mut entries = (0..4)
                .map(|index| {
                    MstNodeEntry::new(
                        key_with_depth(depth, usize::from(tag) * 10 + index),
                        value_cid.clone(),
                        tree.clone(),
                    )
                })
                .collect::<Vec<_>>();
            entries.sort_by(|left, right| left.key().cmp(right.key()));
            nodes.insert(tag, MstNode::new(None, entries));
        }
        let decoder = CountingDecoder {
            nodes,
            decodes: RefCell::new(BTreeMap::new()),
        };
        let mut store = MemoryBlockStore::new();
        for tag in 1u8..=5 {
            store
                .write_block(cid(&[tag]), vec![tag])
                .expect("MST block");
        }

        let limits = MstVerifyLimits {
            max_blocks: 5,
            max_edges: 16,
            max_depth: 5,
            max_revisits: 2,
            ..MstVerifyLimits::default()
        };
        assert!(matches!(
            verify_mst_integrity_bounded(&store, &decoder, &root_cid, limits),
            Err(MstVerifyError::KeyRange { .. })
        ));
        assert!(decoder.decodes.borrow().values().all(|count| *count == 1));
    }
}
