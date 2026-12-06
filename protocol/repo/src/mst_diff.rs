//! MST 差分計算: 2 つの MST root を部分木 CID 一致で枝刈り比較してエントリレベルの差分を返す。

use crate::blockstore::BlockStore;
use crate::mst::{compute_key_depth, MstError, MstNode, MstNodeDecoder};
use neco_atproto_core::Cid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MstDiffEntry {
    pub path: String,
    pub old_cid: Option<Cid>,
    pub new_cid: Option<Cid>,
}

#[derive(Debug, Clone)]
enum StreamItem {
    Tree { cid: Cid, max_layer: usize },
    Leaf { key: String, value: Cid },
}

pub fn diff_mst(
    store: &dyn BlockStore,
    decoder: &dyn MstNodeDecoder,
    old_root: Option<&Cid>,
    new_root: &Cid,
) -> Result<Vec<MstDiffEntry>, MstError> {
    if old_root == Some(new_root) {
        return Ok(Vec::new());
    }

    let mut old_stack = Vec::new();
    if let Some(root) = old_root {
        old_stack.push(StreamItem::Tree {
            cid: root.clone(),
            max_layer: usize::MAX,
        });
    }
    let mut new_stack = vec![StreamItem::Tree {
        cid: new_root.clone(),
        max_layer: usize::MAX,
    }];

    let mut result = Vec::new();

    while !old_stack.is_empty() || !new_stack.is_empty() {
        match (old_stack.last(), new_stack.last()) {
            (
                Some(StreamItem::Tree { cid: old_cid, .. }),
                Some(StreamItem::Tree { cid: new_cid, .. }),
            ) if old_cid == new_cid => {
                old_stack.pop();
                new_stack.pop();
            }
            (
                Some(StreamItem::Tree {
                    max_layer: old_layer,
                    ..
                }),
                Some(StreamItem::Tree {
                    max_layer: new_layer,
                    ..
                }),
            ) => {
                let old_layer = *old_layer;
                let new_layer = *new_layer;
                if old_layer >= new_layer {
                    expand_top(store, decoder, &mut old_stack)?;
                }
                if new_layer >= old_layer {
                    expand_top(store, decoder, &mut new_stack)?;
                }
            }
            (Some(StreamItem::Tree { .. }), _) => {
                expand_top(store, decoder, &mut old_stack)?;
            }
            (_, Some(StreamItem::Tree { .. })) => {
                expand_top(store, decoder, &mut new_stack)?;
            }
            (
                Some(StreamItem::Leaf { key: old_key, .. }),
                Some(StreamItem::Leaf { key: new_key, .. }),
            ) => match old_key.cmp(new_key) {
                core::cmp::Ordering::Less => {
                    if let Some(StreamItem::Leaf { key, value }) = old_stack.pop() {
                        result.push(MstDiffEntry {
                            path: key,
                            old_cid: Some(value),
                            new_cid: None,
                        });
                    }
                }
                core::cmp::Ordering::Greater => {
                    if let Some(StreamItem::Leaf { key, value }) = new_stack.pop() {
                        result.push(MstDiffEntry {
                            path: key,
                            old_cid: None,
                            new_cid: Some(value),
                        });
                    }
                }
                core::cmp::Ordering::Equal => {
                    if let (
                        Some(StreamItem::Leaf {
                            key,
                            value: old_val,
                        }),
                        Some(StreamItem::Leaf { value: new_val, .. }),
                    ) = (old_stack.pop(), new_stack.pop())
                    {
                        if old_val != new_val {
                            result.push(MstDiffEntry {
                                path: key,
                                old_cid: Some(old_val),
                                new_cid: Some(new_val),
                            });
                        }
                    }
                }
            },
            (Some(StreamItem::Leaf { .. }), None) => {
                if let Some(StreamItem::Leaf { key, value }) = old_stack.pop() {
                    result.push(MstDiffEntry {
                        path: key,
                        old_cid: Some(value),
                        new_cid: None,
                    });
                }
            }
            (None, Some(StreamItem::Leaf { .. })) => {
                if let Some(StreamItem::Leaf { key, value }) = new_stack.pop() {
                    result.push(MstDiffEntry {
                        path: key,
                        old_cid: None,
                        new_cid: Some(value),
                    });
                }
            }
            (None, None) => break,
        }
    }

    Ok(result)
}

fn expand_top(
    store: &dyn BlockStore,
    decoder: &dyn MstNodeDecoder,
    stack: &mut Vec<StreamItem>,
) -> Result<(), MstError> {
    let Some(StreamItem::Tree { cid, max_layer }) = stack.pop() else {
        return Ok(());
    };
    let bytes = store
        .read_block(&cid)
        .map_err(|cause| MstError::Store {
            operation: "read MST block",
            cid: cid.clone(),
            cause: Box::new(cause),
        })?
        .ok_or_else(|| MstError::MissingBlock(cid.clone()))?;
    let node: MstNode = decoder.decode_node(&bytes)?;
    let child_layer = match node.entries().first() {
        Some(first) => compute_key_depth(first.key())?.saturating_sub(1),
        None => max_layer.saturating_sub(1),
    };

    for entry in node.entries().iter().rev() {
        if let Some(tree) = entry.tree() {
            stack.push(StreamItem::Tree {
                cid: tree.clone(),
                max_layer: child_layer,
            });
        }
        stack.push(StreamItem::Leaf {
            key: entry.key().to_owned(),
            value: entry.value().clone(),
        });
    }
    if let Some(left) = node.left() {
        stack.push(StreamItem::Tree {
            cid: left.clone(),
            max_layer: child_layer,
        });
    }
    Ok(())
}

pub(crate) fn diff_maps(
    old: std::collections::BTreeMap<String, Cid>,
    new: std::collections::BTreeMap<String, Cid>,
) -> Vec<MstDiffEntry> {
    let mut old = old.into_iter().peekable();
    let mut new = new.into_iter().peekable();
    let mut result = Vec::new();
    while old.peek().is_some() || new.peek().is_some() {
        let ordering = match (old.peek(), new.peek()) {
            (Some((old, _)), Some((new, _))) => old.cmp(new),
            (Some(_), None) => core::cmp::Ordering::Less,
            (None, Some(_)) => core::cmp::Ordering::Greater,
            (None, None) => break,
        };
        match ordering {
            core::cmp::Ordering::Less => {
                if let Some((path, cid)) = old.next() {
                    result.push(MstDiffEntry {
                        path,
                        old_cid: Some(cid),
                        new_cid: None,
                    });
                }
            }
            core::cmp::Ordering::Greater => {
                if let Some((path, cid)) = new.next() {
                    result.push(MstDiffEntry {
                        path,
                        old_cid: None,
                        new_cid: Some(cid),
                    });
                }
            }
            core::cmp::Ordering::Equal => {
                if let (Some((path, old_cid)), Some((_, new_cid))) = (old.next(), new.next()) {
                    if old_cid != new_cid {
                        result.push(MstDiffEntry {
                            path,
                            old_cid: Some(old_cid),
                            new_cid: Some(new_cid),
                        });
                    }
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blockstore::{BlockStoreError, MemoryBlockStore};
    use crate::cid_bridge::compute_cid;
    use crate::dag_cbor_mst::DagCborMstDecoder;
    use crate::mst_write::MstWriter;
    use neco_cid::Codec;
    use std::cell::RefCell;
    use std::collections::HashSet;

    struct CountingBlockStore<'a> {
        inner: &'a MemoryBlockStore,
        reads: RefCell<Vec<Cid>>,
    }

    impl BlockStore for CountingBlockStore<'_> {
        fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
            self.reads.borrow_mut().push(cid.clone());
            self.inner.read_block(cid)
        }

        fn write_block(&mut self, _cid: Cid, _data: Vec<u8>) -> Result<(), BlockStoreError> {
            Ok(())
        }
    }

    fn cid_for(label: &str) -> Cid {
        let binary = compute_cid(Codec::Raw, label.as_bytes()).unwrap();
        crate::binary_cid_to_core(&binary).unwrap()
    }

    #[test]
    fn diff_mst_prunes_identical_subtrees_without_reading_child_blocks() {
        let mut store = MemoryBlockStore::new();
        let mut root: Option<Cid> = None;
        for i in 0..80 {
            let key = format!("app.bsky.feed.post/rec{i:04}");
            let next = MstWriter::new(&mut store)
                .insert(root.as_ref(), &key, cid_for(&format!("v1-{i}")))
                .unwrap();
            root = Some(next);
        }
        let old_root = root.unwrap();
        let total_old_blocks = store.iter().count();
        assert!(total_old_blocks > 5);

        let new_root = MstWriter::new(&mut store)
            .insert(
                Some(&old_root),
                "app.bsky.feed.post/rec0040",
                cid_for("v2-40"),
            )
            .unwrap();

        let counting = CountingBlockStore {
            inner: &store,
            reads: RefCell::new(Vec::new()),
        };
        let decoder = DagCborMstDecoder;
        let diff = diff_mst(&counting, &decoder, Some(&old_root), &new_root).unwrap();
        assert_eq!(
            diff,
            vec![MstDiffEntry {
                path: "app.bsky.feed.post/rec0040".to_owned(),
                old_cid: Some(cid_for("v1-40")),
                new_cid: Some(cid_for("v2-40")),
            }]
        );

        let unique_reads: HashSet<_> = counting.reads.borrow().iter().cloned().collect();
        assert!(
            unique_reads.len() < total_old_blocks,
            "expected subtree pruning: read {} blocks out of {} old blocks",
            unique_reads.len(),
            total_old_blocks
        );

        let same_counting = CountingBlockStore {
            inner: &store,
            reads: RefCell::new(Vec::new()),
        };
        assert!(
            diff_mst(&same_counting, &decoder, Some(&new_root), &new_root)
                .unwrap()
                .is_empty()
        );
        assert_eq!(same_counting.reads.borrow().len(), 0);
    }
}
