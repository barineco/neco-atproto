//! Mutable MST writer backed by a block store.

use crate::blockstore::BlockStore;
use crate::cid_bridge::{binary_cid_to_core, compute_cid};
use crate::dag_cbor_mst::{encode_mst_node, DagCborMstDecoder};
use crate::mst::{compute_key_depth, MstError, MstNode, MstNodeEntry, MstWalker};
use neco_atproto_core::Cid;
use neco_cid::Codec;

#[derive(Debug)]
struct KeyValue {
    key: String,
    value: Cid,
    depth: usize,
}

pub struct MstWriter<'a, S: BlockStore> {
    store: &'a mut S,
    decoder: DagCborMstDecoder,
    limits: crate::mst_verify::MstVerifyLimits,
    written_nodes: usize,
    written_bytes: usize,
}

impl<'a, S: BlockStore> MstWriter<'a, S> {
    pub fn new(store: &'a mut S) -> Self {
        Self {
            store,
            decoder: DagCborMstDecoder,
            limits: crate::mst_verify::MstVerifyLimits::default(),
            written_nodes: 0,
            written_bytes: 0,
        }
    }

    pub fn with_limits(mut self, limits: crate::mst_verify::MstVerifyLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn insert(&mut self, root: Option<&Cid>, key: &str, value: Cid) -> Result<Cid, MstError> {
        if key.is_empty() || key.len() > self.limits.max_node_bytes {
            return Err(MstError::LimitExceeded);
        }
        let mut entries = match root {
            Some(root) => self.load_entries(root)?,
            None => Vec::new(),
        };
        let depth = compute_key_depth(key)?;

        match entries.binary_search_by(|entry| entry.key.as_str().cmp(key)) {
            Ok(index) => {
                let entry = entries.get_mut(index).ok_or(MstError::InvalidStructure)?;
                entry.value = value;
                entry.depth = depth;
            }
            Err(index) => entries.insert(
                index,
                KeyValue {
                    key: key.to_owned(),
                    value,
                    depth,
                },
            ),
        }

        self.build_root(&entries)
    }

    pub fn delete(&mut self, root: &Cid, key: &str) -> Result<Cid, MstError> {
        let mut entries = self.load_entries(root)?;
        let Ok(index) = entries.binary_search_by(|entry| entry.key.as_str().cmp(key)) else {
            return Err(MstError::KeyNotFound(key.to_owned()));
        };
        entries.remove(index);

        self.build_root(&entries)
    }

    fn load_entries(&self, root: &Cid) -> Result<Vec<KeyValue>, MstError> {
        MstWalker::new(&*self.store, &self.decoder)
            .with_limits(self.limits)
            .verified_map(root)?
            .into_iter()
            .map(|(key, value)| {
                Ok(KeyValue {
                    depth: compute_key_depth(&key)?,
                    key,
                    value,
                })
            })
            .collect()
    }

    pub fn build_map(
        &mut self,
        records: &std::collections::BTreeMap<String, Cid>,
    ) -> Result<Cid, MstError> {
        if records.len() > self.limits.max_entries
            || records
                .keys()
                .any(|key| key.is_empty() || key.len() > self.limits.max_node_bytes)
        {
            return Err(MstError::LimitExceeded);
        }
        let entries = records
            .iter()
            .map(|(key, value)| {
                Ok(KeyValue {
                    key: key.clone(),
                    value: value.clone(),
                    depth: compute_key_depth(key)?,
                })
            })
            .collect::<Result<Vec<_>, MstError>>()?;
        self.build_root(&entries)
    }

    fn build_root(&mut self, entries: &[KeyValue]) -> Result<Cid, MstError> {
        if entries.len() > self.limits.max_entries {
            return Err(MstError::LimitExceeded);
        }
        self.written_nodes = 0;
        self.written_bytes = 0;
        let root = if entries.is_empty() {
            self.store_node(MstNode::new(None, Vec::new()))?
        } else {
            let depth = entries
                .iter()
                .map(|entry| entry.depth)
                .max()
                .ok_or(MstError::InvalidStructure)?;
            self.build_node(entries, depth)?
        };
        crate::mst_verify::verify_mst_integrity_bounded(
            &*self.store,
            &self.decoder,
            &root,
            self.limits,
        )
        .map_err(|cause| MstError::Verification(Box::new(cause)))?;
        Ok(root)
    }

    fn build_node(&mut self, entries: &[KeyValue], depth: usize) -> Result<Cid, MstError> {
        let mut root_indexes = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            if entry.depth == depth {
                root_indexes.push(index);
            }
        }

        if root_indexes.is_empty() {
            let next_depth = entries
                .iter()
                .map(|entry| entry.depth)
                .max()
                .ok_or(MstError::InvalidStructure)?;
            if next_depth == depth {
                return Err(MstError::InvalidStructure);
            }
            return self.build_node(entries, next_depth);
        }

        let left = match root_indexes.first().copied() {
            Some(0) | None => None,
            Some(first_root) => {
                let prefix = entries
                    .get(..first_root)
                    .ok_or(MstError::InvalidStructure)?;
                Some(self.build_child(prefix, depth)?)
            }
        };

        let mut node_entries = Vec::with_capacity(root_indexes.len());
        for (position, entry_index) in root_indexes.iter().copied().enumerate() {
            let entry = entries.get(entry_index).ok_or(MstError::InvalidStructure)?;
            let tail_start = entry_index + 1;
            let child_slice = match root_indexes.get(position + 1).copied() {
                Some(next_index) => entries
                    .get(tail_start..next_index)
                    .ok_or(MstError::InvalidStructure)?,
                None => entries
                    .get(tail_start..)
                    .ok_or(MstError::InvalidStructure)?,
            };
            let tree = if child_slice.is_empty() {
                None
            } else {
                Some(self.build_child(child_slice, depth)?)
            };
            node_entries.push(MstNodeEntry::new(
                entry.key.clone(),
                entry.value.clone(),
                tree,
            ));
        }

        self.store_node(MstNode::new(left, node_entries))
    }

    fn build_child(&mut self, entries: &[KeyValue], parent_depth: usize) -> Result<Cid, MstError> {
        if entries.is_empty() {
            return Err(MstError::InvalidStructure);
        }

        let child_depth = entries
            .iter()
            .map(|entry| entry.depth)
            .max()
            .ok_or(MstError::InvalidStructure)?;
        if child_depth >= parent_depth {
            return Err(MstError::InvalidStructure);
        }
        let mut current_cid = self.build_node(entries, child_depth)?;

        for _intermediate in (child_depth + 1)..parent_depth {
            let wrapper = MstNode::new(Some(current_cid), Vec::new());
            current_cid = self.store_node(wrapper)?;
        }

        Ok(current_cid)
    }

    fn store_node(&mut self, node: MstNode) -> Result<Cid, MstError> {
        let bytes = encode_mst_node(&node)?;
        self.written_nodes = self.written_nodes.saturating_add(1);
        self.written_bytes = self.written_bytes.saturating_add(bytes.len());
        if self.written_nodes > self.limits.max_blocks
            || self.written_bytes > self.limits.max_bytes
            || bytes.len() > self.limits.max_node_bytes
        {
            return Err(MstError::LimitExceeded);
        }
        let binary = compute_cid(Codec::DagCbor, &bytes).map_err(MstError::InvalidCid)?;
        let cid = binary_cid_to_core(&binary).map_err(MstError::InvalidCid)?;
        self.store
            .write_block(cid.clone(), bytes)
            .map_err(|cause| MstError::Store {
                operation: "build MST write",
                cid: cid.clone(),
                cause: Box::new(cause),
            })?;
        Ok(cid)
    }
}

#[cfg(test)]
mod tests {
    use super::MstWriter;
    use crate::blockstore::{BlockStore, MemoryBlockStore};
    use crate::dag_cbor_mst::DagCborMstDecoder;
    use crate::mst::{MstNodeDecoder, MstWalker};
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

    #[test]
    fn empty_mst_insert_returns_readable_root() {
        let key = "app.bsky.feed.post/3k7c4o5j7z2";
        let value = raw_cid(b"mst-write-insert");
        let mut store = MemoryBlockStore::new();
        let root = {
            let mut writer = MstWriter::new(&mut store);
            writer.insert(None, key, value.clone()).expect("insert")
        };

        let found = MstWalker::new(&store, &DagCborMstDecoder)
            .find(&root, key)
            .expect("find");

        assert_eq!(found, Some(value));
    }

    #[test]
    fn insert_then_delete_returns_empty_root() {
        let key = "app.bsky.feed.post/0011";
        let value = raw_cid(b"mst-write-delete");
        let mut store = MemoryBlockStore::new();
        let (inserted_root, deleted_root) = {
            let mut writer = MstWriter::new(&mut store);
            let inserted_root = writer.insert(None, key, value).expect("insert");
            let deleted_root = writer.delete(&inserted_root, key).expect("delete");
            (inserted_root, deleted_root)
        };
        let deleted_bytes = store
            .read_block(&deleted_root)
            .expect("read block")
            .expect("stored root");
        let node = DagCborMstDecoder
            .decode_node(&deleted_bytes)
            .expect("decode");

        assert_ne!(inserted_root, deleted_root);
        assert!(node.left().is_none());
        assert!(node.entries().is_empty());
    }

    #[test]
    fn insertion_order_produces_same_root() {
        let keys = [
            ("app.bsky.feed.post/0010", raw_cid(b"value-0010")),
            ("app.bsky.feed.post/0011", raw_cid(b"value-0011")),
            ("app.bsky.feed.post/0012", raw_cid(b"value-0012")),
        ];

        let mut store_a = MemoryBlockStore::new();
        let root_a = {
            let mut writer_a = MstWriter::new(&mut store_a);
            let mut root_a = None;
            for (key, value) in &keys {
                root_a = Some(
                    writer_a
                        .insert(root_a.as_ref(), key, value.clone())
                        .expect("insert a"),
                );
            }
            root_a.expect("root a")
        };

        let mut store_b = MemoryBlockStore::new();
        let root_b = {
            let mut writer_b = MstWriter::new(&mut store_b);
            let mut root_b = None;
            for (key, value) in keys.iter().rev() {
                root_b = Some(
                    writer_b
                        .insert(root_b.as_ref(), key, value.clone())
                        .expect("insert b"),
                );
            }
            root_b.expect("root b")
        };

        assert_eq!(root_a, root_b);
    }
}
