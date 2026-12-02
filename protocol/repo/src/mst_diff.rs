//! MST 差分計算: 2 つの MST root を比較してエントリレベルの差分を返す。

use crate::blockstore::BlockStore;
use crate::mst::{MstError, MstNodeDecoder, MstWalker};
use neco_atproto_core::Cid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MstDiffEntry {
    pub path: String,
    pub old_cid: Option<Cid>, // None = create
    pub new_cid: Option<Cid>, // None = delete
}

pub fn diff_mst(
    store: &dyn BlockStore,
    decoder: &dyn MstNodeDecoder,
    old_root: Option<&Cid>,
    new_root: &Cid,
) -> Result<Vec<MstDiffEntry>, MstError> {
    let walker = MstWalker::new(store, decoder);
    let old = match old_root {
        Some(root) => walker.verified_map(root)?,
        None => std::collections::BTreeMap::new(),
    };
    let new = walker.verified_map(new_root)?;
    Ok(diff_maps(old, new))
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
