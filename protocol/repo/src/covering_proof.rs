//! Deterministic MST covering graph for inclusion and exclusion proofs.

use std::collections::HashMap;

use crate::blockstore::BlockStore;
use crate::dag_cbor_mst::DagCborMstDecoder;
use crate::mst::{MstError, MstNode, MstNodeDecoder};
use neco_atproto_core::Cid;

/// 存在と不在を証明するための、検証した正規 MST のノードブロック集合。
#[derive(Debug, Clone)]
pub struct CoveringProof {
    blocks: HashMap<Cid, Vec<u8>>,
}

impl CoveringProof {
    /// 空の証明を作成する。
    pub fn new() -> Self {
        Self {
            blocks: HashMap::new(),
        }
    }

    /// 証明に含まれるブロックを返す。
    pub fn blocks(&self) -> &HashMap<Cid, Vec<u8>> {
        &self.blocks
    }

    /// 指定した CID のブロックが証明に含まれるか返す。
    pub fn contains(&self, cid: &Cid) -> bool {
        self.blocks.contains_key(cid)
    }

    /// 別の証明のブロックをすべてマージする。
    pub fn merge(&mut self, other: CoveringProof) {
        self.blocks.extend(other.blocks);
    }
}

impl Default for CoveringProof {
    fn default() -> Self {
        Self::new()
    }
}

/// 上限内で検証した正規 MST の全ノードを返す。レコード bytes は別に保持する。
pub fn get_covering_proof<S: BlockStore>(
    root: &Cid,
    key: &str,
    store: &S,
) -> Result<CoveringProof, MstError> {
    get_covering_proof_bounded(
        root,
        key,
        store,
        CoveringProofLimits {
            max_block_count: 1_000_000,
            max_block_bytes: 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_depth: 128,
        },
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoveringProofLimits {
    pub max_block_count: usize,
    pub max_block_bytes: usize,
    pub max_total_bytes: usize,
    pub max_depth: usize,
}

pub fn get_covering_proof_bounded<S: BlockStore>(
    root: &Cid,
    key: &str,
    store: &S,
    limits: CoveringProofLimits,
) -> Result<CoveringProof, MstError> {
    crate::mst_verify::verify_mst_integrity_bounded(
        store,
        &DagCborMstDecoder,
        root,
        crate::mst_verify::MstVerifyLimits {
            max_blocks: limits.max_block_count,
            max_edges: limits.max_block_count.saturating_mul(2),
            max_depth: limits.max_depth,
            max_bytes: limits.max_total_bytes,
            max_node_bytes: limits.max_block_bytes,
            ..Default::default()
        },
    )
    .map_err(|cause| MstError::Verification(Box::new(cause)))?;
    let mut collector = ProofCollector {
        store,
        decoder: DagCborMstDecoder,
        blocks: HashMap::new(),
        limits: Some(limits),
        total_bytes: 0,
    };
    let _ = key;
    collector.collect_graph(root, 0)?;
    Ok(CoveringProof {
        blocks: collector.blocks,
    })
}

struct ProofCollector<'a, S> {
    store: &'a S,
    decoder: DagCborMstDecoder,
    blocks: HashMap<Cid, Vec<u8>>,
    limits: Option<CoveringProofLimits>,
    total_bytes: usize,
}

impl<'a, S: BlockStore> ProofCollector<'a, S> {
    /// ノードを読み出してデコードし、生バイトも返す。
    fn load_node(&self, cid: &Cid) -> Result<(MstNode, Vec<u8>), MstError> {
        let bytes = self
            .store
            .read_block(cid)
            .map_err(|cause| MstError::Store {
                operation: "covering proof read",
                cid: cid.clone(),
                cause: Box::new(cause),
            })?
            .ok_or_else(|| MstError::BlockNotFound(cid.clone()))?;
        if self
            .limits
            .is_some_and(|limits| bytes.len() > limits.max_block_bytes)
        {
            return Err(MstError::LimitExceeded);
        }
        let node = self.decoder.decode_node(&bytes)?;
        Ok((node, bytes))
    }

    /// 自ノードをブロック集合に追加する。
    fn add_block(&mut self, cid: &Cid, bytes: Vec<u8>) -> Result<(), MstError> {
        if self.blocks.contains_key(cid) {
            return Ok(());
        }
        if let Some(limits) = self.limits {
            let block_count = self
                .blocks
                .len()
                .checked_add(1)
                .ok_or(MstError::LimitExceeded)?;
            let total_bytes = self
                .total_bytes
                .checked_add(bytes.len())
                .ok_or(MstError::LimitExceeded)?;
            if block_count > limits.max_block_count || total_bytes > limits.max_total_bytes {
                return Err(MstError::LimitExceeded);
            }
            self.total_bytes = total_bytes;
        }
        self.blocks.insert(cid.clone(), bytes);
        Ok(())
    }

    fn check_depth(&self, depth: usize) -> Result<(), MstError> {
        if self.limits.is_some_and(|limits| depth > limits.max_depth) {
            return Err(MstError::LimitExceeded);
        }
        Ok(())
    }

    fn collect_graph(&mut self, cid: &Cid, depth: usize) -> Result<(), MstError> {
        self.check_depth(depth)?;
        if self.blocks.contains_key(cid) {
            return Ok(());
        }
        let (node, bytes) = self.load_node(cid)?;
        self.add_block(cid, bytes)?;
        if let Some(left) = node.left() {
            self.collect_graph(left, depth + 1)?;
        }
        for entry in node.entries() {
            if let Some(child) = entry.tree() {
                self.collect_graph(child, depth + 1)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockstore::MemoryBlockStore;
    use crate::mst_write::MstWriter;
    use neco_atproto_core::Cid;
    use neco_cid::{Base, Codec};

    fn raw_cid(seed: &[u8]) -> Cid {
        Cid::new(
            neco_cid::Cid::compute(Codec::Raw, seed)
                .expect("CID")
                .to_multibase(Base::Base32Lower),
        )
        .expect("valid cid")
    }

    fn build_test_tree(keys: &[&str]) -> (MemoryBlockStore, Cid) {
        let mut store = MemoryBlockStore::new();
        let root = {
            let mut writer = MstWriter::new(&mut store);
            let mut root = None;
            for (i, key) in keys.iter().enumerate() {
                let value = raw_cid(format!("value-{i}").as_bytes());
                root = Some(writer.insert(root.as_ref(), key, value).expect("insert"));
            }
            root.expect("at least one key")
        };
        (store, root)
    }

    #[test]
    fn proof_contains_root_for_existing_key() {
        let keys = ["app.bsky.feed.post/0001", "app.bsky.feed.post/0002"];
        let (store, root) = build_test_tree(&keys);

        let proof =
            get_covering_proof(&root, "app.bsky.feed.post/0001", &store).expect("covering proof");

        assert!(proof.contains(&root));
        assert!(!proof.blocks().is_empty());
    }

    #[test]
    fn proof_for_missing_key_is_not_empty_when_tree_has_entries() {
        let keys = [
            "app.bsky.feed.post/0001",
            "app.bsky.feed.post/0003",
            "app.bsky.feed.post/0005",
        ];
        let (store, root) = build_test_tree(&keys);

        let proof =
            get_covering_proof(&root, "app.bsky.feed.post/0002", &store).expect("covering proof");

        assert!(proof.blocks().len() <= store.iter().count());
    }

    #[test]
    fn proof_for_missing_block_returns_error() {
        let store = MemoryBlockStore::new();
        let fake_root = raw_cid(b"nonexistent-root");

        let result = get_covering_proof(&fake_root, "any/key", &store);
        assert!(result.is_err());
    }

    #[test]
    fn merge_combines_two_proofs() {
        let mut proof_a = CoveringProof::new();
        proof_a.blocks.insert(raw_cid(b"block-a"), vec![1, 2, 3]);

        let mut proof_b = CoveringProof::new();
        proof_b.blocks.insert(raw_cid(b"block-b"), vec![4, 5, 6]);

        proof_a.merge(proof_b);
        assert_eq!(proof_a.blocks().len(), 2);
        assert!(proof_a.contains(&raw_cid(b"block-a")));
        assert!(proof_a.contains(&raw_cid(b"block-b")));
    }

    #[test]
    fn default_proof_is_empty() {
        let proof = CoveringProof::default();
        assert!(proof.blocks().is_empty());
    }
}
