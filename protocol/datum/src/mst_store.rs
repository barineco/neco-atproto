use crate::error::DatumError;
use crate::query::{IndexEntry, IndexQuery};
use crate::store::IndexStore;
use neco_atproto_core::Cid;
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::cid_bridge::{binary_cid_to_core, compute_cid};
use neco_atproto_repo::mst::{MstError, MstWalker};
use neco_atproto_repo::DagCborMstDecoder;
use neco_atproto_repo::MstWriter;
use neco_cid::Codec;
use std::collections::HashMap;

/// MST を secondary index バックエンドとして使う IndexStore 実装。
/// namespace とレコード鍵の UTF-8 bytes を 16 進表記で可逆に保存する。
#[derive(Clone)]
pub struct MstIndexStore {
    block_store: MemoryBlockStore,
    hash_entries: HashMap<(String, String, Vec<u8>), Vec<String>>,
    root: Option<Cid>,
    record_sources: HashMap<(String, String, String), Cid>,
    indexed_revisions: HashMap<String, crate::snapshot::IndexedRevision>,
    mutation_identity: std::sync::Arc<()>,
    candidate_base_identity: Option<std::sync::Arc<()>>,
}

impl MstIndexStore {
    pub fn new() -> Self {
        Self {
            block_store: MemoryBlockStore::new(),
            hash_entries: HashMap::new(),
            root: None,
            record_sources: HashMap::new(),
            indexed_revisions: HashMap::new(),
            mutation_identity: std::sync::Arc::new(()),
            candidate_base_identity: None,
        }
    }

    fn mark_mutation(&mut self) {
        self.mutation_identity = std::sync::Arc::new(());
    }

    /// forward MST key を組み立てる。
    /// namespace、索引値、レコード鍵の可逆な成分から作る。
    fn make_forward_key(repo: &str, index_name: &str, key: &[u8], rkey: &str) -> String {
        format!(
            "i/{}/{}/f/{}!{}",
            hex(repo.as_bytes()),
            hex(index_name.as_bytes()),
            hex(key),
            hex(rkey.as_bytes())
        )
    }

    /// forward key を suffix 要素に分解する。
    /// 索引値とレコード鍵の 16 進表記を復元する。
    fn split_suffix(suffix: &str) -> Option<(Vec<u8>, String)> {
        let (key, rkey) = suffix.split_once('!')?;
        let index_key = unhex(key)?;
        let rkey = String::from_utf8(unhex(rkey)?).ok()?;
        Some((index_key, rkey))
    }

    /// reverse MST key を組み立てる。
    /// namespace とレコード鍵の bytes を可逆に符号化する。
    fn make_reverse_key(repo: &str, index_name: &str, rkey: &str) -> String {
        format!(
            "i/{}/{}/r/{}",
            hex(repo.as_bytes()),
            hex(index_name.as_bytes()),
            hex(rkey.as_bytes())
        )
    }

    /// バイト列をブロックとして保存し、その CID を返す。
    fn store_block(&mut self, data: &[u8]) -> Result<Cid, DatumError> {
        let binary = compute_cid(Codec::Raw, data).map_err(DatumError::CidBridge)?;
        let cid = binary_cid_to_core(&binary).map_err(DatumError::CidBridge)?;
        self.block_store
            .write_block(cid.clone(), data.to_vec())
            .map_err(DatumError::block_store_cause)?;
        Ok(cid)
    }

    /// MST にキーと値 CID を挿入し root を更新する。
    fn mst_insert(&mut self, key: &str, value: Cid) -> Result<(), DatumError> {
        let new_root = {
            let mut writer = MstWriter::new(&mut self.block_store);
            writer
                .insert(self.root.as_ref(), key, value)
                .map_err(DatumError::Mst)?
        };
        self.root = Some(new_root);
        Ok(())
    }

    /// MST からキーを削除し root を更新する。存在しない場合は無視する。
    fn mst_delete(&mut self, key: &str) -> Result<(), DatumError> {
        let root = match &self.root {
            Some(r) => r.clone(),
            None => return Ok(()),
        };
        let new_root = {
            let mut writer = MstWriter::new(&mut self.block_store);
            match writer.delete(&root, key) {
                Ok(r) => r,
                Err(MstError::KeyNotFound(_)) => return Ok(()),
                Err(e) => return Err(DatumError::Mst(e)),
            }
        };
        self.root = Some(new_root);
        Ok(())
    }

    /// reverse エントリから index_key リストを取得する。
    fn get_reverse_keys(
        &self,
        repo: &str,
        index_name: &str,
        rkey: &str,
    ) -> Result<Vec<Vec<u8>>, DatumError> {
        let Some(root) = &self.root else {
            return Ok(Vec::new());
        };
        let rev_key = Self::make_reverse_key(repo, index_name, rkey);
        let walker = MstWalker::new(&self.block_store, &DagCborMstDecoder);
        let Some(cid) = walker.find(root, &rev_key).map_err(DatumError::Mst)? else {
            return Ok(Vec::new());
        };
        let bytes = self
            .block_store
            .read_block(&cid)
            .map_err(DatumError::block_store_cause)?
            .ok_or_else(|| {
                DatumError::InvalidArgument(format!("missing reverse block {}", cid.as_str()))
            })?;
        decode_reverse_keys(&bytes)
    }

    pub fn hash_insert(
        &mut self,
        repo: &str,
        index_name: &str,
        tag: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        self.mark_mutation();
        let key = (repo.to_string(), index_name.to_string(), tag.to_vec());
        let entries = self.hash_entries.entry(key).or_default();
        if !entries.iter().any(|entry| entry == rkey) {
            entries.push(rkey.to_owned());
        }
        Ok(())
    }

    pub fn hash_get(
        &self,
        repo: &str,
        index_name: &str,
        tag: &[u8],
    ) -> Result<Vec<String>, DatumError> {
        let key = (repo.to_string(), index_name.to_string(), tag.to_vec());
        Ok(self.hash_entries.get(&key).cloned().unwrap_or_default())
    }

    pub fn hash_delete(
        &mut self,
        repo: &str,
        index_name: &str,
        tag: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        self.mark_mutation();
        let key = (repo.to_string(), index_name.to_string(), tag.to_vec());
        if let Some(rkeys) = self.hash_entries.get_mut(&key) {
            rkeys.retain(|r| r != rkey);
            if rkeys.is_empty() {
                self.hash_entries.remove(&key);
            }
        }
        Ok(())
    }
}

impl Default for MstIndexStore {
    fn default() -> Self {
        Self::new()
    }
}

impl crate::record_store::RecordStore for MstIndexStore {
    fn put_record(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
        value: &[u8],
    ) -> Result<(), DatumError> {
        self.mark_mutation();
        let key = format!(
            "r/{}/{}/{}",
            hex(repo.as_bytes()),
            hex(collection.as_bytes()),
            hex(rkey.as_bytes())
        );
        let cid = self.store_block(value)?;
        self.mst_insert(&key, cid)?;
        Ok(())
    }

    fn get_record(
        &self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<Vec<u8>>, DatumError> {
        let root = match &self.root {
            Some(r) => r,
            None => return Ok(None),
        };
        let key = format!(
            "r/{}/{}/{}",
            hex(repo.as_bytes()),
            hex(collection.as_bytes()),
            hex(rkey.as_bytes())
        );
        let walker = MstWalker::new(&self.block_store, &DagCborMstDecoder);
        let cid = match walker.find(root, &key) {
            Ok(Some(c)) => c,
            Ok(None) => return Ok(None),
            Err(e) => return Err(DatumError::Mst(e)),
        };
        match self.block_store.read_block(&cid) {
            Ok(Some(b)) => Ok(Some(b)),
            Ok(None) => Ok(None),
            Err(cause) => Err(DatumError::block_store_cause(cause)),
        }
    }

    fn delete_record(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<(), DatumError> {
        self.mark_mutation();
        let key = format!(
            "r/{}/{}/{}",
            hex(repo.as_bytes()),
            hex(collection.as_bytes()),
            hex(rkey.as_bytes())
        );
        self.mst_delete(&key)
    }
}

impl IndexStore for MstIndexStore {
    fn clear_repository_projection(&mut self, repo: &str) -> Result<(), DatumError> {
        self.mark_mutation();
        let owned = self
            .record_sources
            .keys()
            .filter(|(source, _, _)| source == repo)
            .map(|(_, collection, rkey)| (collection.clone(), rkey.clone()))
            .collect::<Vec<_>>();
        let schemas = self
            .indexed_revisions
            .get(repo)
            .map(|source| source.schemas().to_vec())
            .unwrap_or_default();
        for (collection, rkey) in owned {
            for schema in schemas
                .iter()
                .filter(|schema| schema.collection() == collection)
            {
                self.delete(repo, schema.index(), &rkey)?;
                for ((source, index, _), members) in &mut self.hash_entries {
                    if source == repo && index == schema.index() {
                        members.retain(|member| member != &rkey);
                    }
                }
            }
            crate::record_store::RecordStore::delete_record(self, repo, &collection, &rkey)?;
            self.record_sources
                .remove(&(repo.to_owned(), collection, rkey));
        }
        self.hash_entries.retain(|_, members| !members.is_empty());
        Ok(())
    }

    fn candidate(&self) -> Result<Self, DatumError> {
        let mut candidate = self.clone();
        candidate.candidate_base_identity = Some(self.mutation_identity.clone());
        Ok(candidate)
    }
    fn replace_candidate(
        &mut self,
        mut candidate: Self,
        repo: &str,
        expected: Option<&crate::snapshot::IndexedRevision>,
    ) -> Result<(), DatumError> {
        if !candidate
            .candidate_base_identity
            .as_ref()
            .is_some_and(|base| std::sync::Arc::ptr_eq(base, &self.mutation_identity))
        {
            return Err(DatumError::Snapshot(
                crate::snapshot::SnapshotCondition::ConcurrentMutation {
                    expected: candidate
                        .candidate_base_identity
                        .as_ref()
                        .map(|identity| std::sync::Arc::as_ptr(identity) as usize),
                    actual: std::sync::Arc::as_ptr(&self.mutation_identity) as usize,
                },
            ));
        }
        if self.indexed_revision(repo)?.as_ref() != expected {
            return Err(DatumError::Snapshot(
                crate::snapshot::SnapshotCondition::BaseMismatch {
                    indexed: candidate
                        .indexed_revision(repo)?
                        .ok_or(DatumError::Snapshot(
                            crate::snapshot::SnapshotCondition::MissingSource,
                        ))?
                        .commit()
                        .clone(),
                    supplied: self
                        .indexed_revision(repo)?
                        .map(|source| source.commit().clone()),
                },
            ));
        }
        candidate.mark_mutation();
        candidate.candidate_base_identity = None;
        *self = candidate;
        Ok(())
    }
    fn indexed_revision(
        &self,
        repo: &str,
    ) -> Result<Option<crate::snapshot::IndexedRevision>, DatumError> {
        Ok(self.indexed_revisions.get(repo).cloned())
    }
    fn set_indexed_revision(
        &mut self,
        revision: crate::snapshot::IndexedRevision,
    ) -> Result<(), DatumError> {
        self.mark_mutation();
        self.indexed_revisions
            .insert(revision.did().as_str().to_owned(), revision);
        Ok(())
    }
    fn set_record_source(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
        cid: Cid,
    ) -> Result<(), DatumError> {
        self.mark_mutation();
        self.record_sources.insert(
            (repo.to_owned(), collection.to_owned(), rkey.to_owned()),
            cid,
        );
        Ok(())
    }
    fn delete_record_source(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<(), DatumError> {
        self.mark_mutation();
        self.record_sources
            .remove(&(repo.to_owned(), collection.to_owned(), rkey.to_owned()));
        Ok(())
    }
    fn insert(
        &mut self,
        repo: &str,
        index_name: &str,
        key: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        self.mark_mutation();
        let fwd_key = Self::make_forward_key(repo, index_name, key, rkey);
        let sentinel = self.store_block(&[])?;
        self.mst_insert(&fwd_key, sentinel)?;

        let mut existing = self.get_reverse_keys(repo, index_name, rkey)?;
        if !existing.iter().any(|k| k == key) {
            existing.push(key.to_vec());
        }
        let rev_data = encode_reverse_keys(&existing);
        let rev_cid = self.store_block(&rev_data)?;
        let rev_key = Self::make_reverse_key(repo, index_name, rkey);
        self.mst_insert(&rev_key, rev_cid)?;

        Ok(())
    }

    fn delete(&mut self, repo: &str, index_name: &str, rkey: &str) -> Result<(), DatumError> {
        self.mark_mutation();
        let keys = self.get_reverse_keys(repo, index_name, rkey)?;
        if keys.is_empty() {
            return Ok(());
        }

        for key in &keys {
            let fwd_key = Self::make_forward_key(repo, index_name, key, rkey);
            self.mst_delete(&fwd_key)?;
        }

        let rev_key = Self::make_reverse_key(repo, index_name, rkey);
        self.mst_delete(&rev_key)?;

        Ok(())
    }

    fn clear(&mut self, repo: &str, index_name: &str) -> Result<(), DatumError> {
        self.mark_mutation();
        if let Some(root) = self.root.clone() {
            let prefix = format!("i/{}/{}/", hex(repo.as_bytes()), hex(index_name.as_bytes()));

            let keys: Vec<String> = {
                let walker = MstWalker::new(&self.block_store, &DagCborMstDecoder);
                walker
                    .list_by_prefix(&root, &prefix, None, None)
                    .map_err(DatumError::Mst)?
                    .into_iter()
                    .map(|(k, _)| k)
                    .collect()
            };

            for key in keys {
                self.mst_delete(&key)?;
            }
        }

        self.hash_entries.retain(|(entry_repo, entry_index, _), _| {
            entry_repo != repo || entry_index != index_name
        });

        Ok(())
    }

    fn query(&self, query: &IndexQuery) -> Result<Vec<IndexEntry>, DatumError> {
        if query.limit == 0 {
            return Ok(Vec::new());
        }
        let root = match &self.root {
            Some(r) => r,
            None => return Ok(Vec::new()),
        };

        let fwd_prefix = format!(
            "i/{}/{}/f/",
            hex(query.repo.as_bytes()),
            hex(query.index_name.as_bytes())
        );

        let walker = MstWalker::new(&self.block_store, &DagCborMstDecoder);

        let cursor_mst_key: Option<String> = match &query.cursor {
            Some(c) => Some(
                cursor_to_mst_key(&query.repo, &query.index_name, c).ok_or_else(|| {
                    DatumError::InvalidArgument("invalid index cursor encoding".to_owned())
                })?,
            ),
            None => None,
        };

        let scan_prefix = match &query.prefix {
            Some(p) => format!("{}{}", fwd_prefix, hex(p)),
            None => fwd_prefix.clone(),
        };

        let cursor_str = cursor_mst_key.as_deref();

        let mut results = Vec::new();

        if query.reverse {
            let all = walker
                .list_by_prefix(root, &scan_prefix, None, None)
                .map_err(DatumError::Mst)?;

            for (mst_key, _) in all.into_iter().rev() {
                let Some(suffix) = mst_key.strip_prefix(&fwd_prefix) else {
                    continue;
                };
                let (index_key, rkey) = match Self::split_suffix(suffix) {
                    Some(pair) => pair,
                    None => continue,
                };

                if let Some(c) = cursor_str {
                    if mst_key.as_str() >= c {
                        continue;
                    }
                }

                results.push(IndexEntry {
                    rkey: rkey.to_string(),
                    index_key,
                });
                if results.len() >= query.limit {
                    break;
                }
            }
        } else {
            let all = walker
                .list_by_prefix(root, &scan_prefix, cursor_str, Some(query.limit))
                .map_err(DatumError::Mst)?;

            for (mst_key, _) in all {
                let Some(suffix) = mst_key.strip_prefix(&fwd_prefix) else {
                    continue;
                };
                let (index_key, rkey) = match Self::split_suffix(suffix) {
                    Some(pair) => pair,
                    None => continue,
                };

                if let Some(c) = cursor_str {
                    if mst_key.as_str() <= c {
                        continue;
                    }
                }

                results.push(IndexEntry {
                    rkey: rkey.to_string(),
                    index_key,
                });
                if results.len() >= query.limit {
                    break;
                }
            }
        }

        Ok(results)
    }

    fn hash_insert(
        &mut self,
        repo: &str,
        index_name: &str,
        tag: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        MstIndexStore::hash_insert(self, repo, index_name, tag, rkey)
    }

    fn hash_get(
        &self,
        repo: &str,
        index_name: &str,
        tag: &[u8],
    ) -> Result<Vec<String>, DatumError> {
        MstIndexStore::hash_get(self, repo, index_name, tag)
    }

    fn hash_delete(
        &mut self,
        repo: &str,
        index_name: &str,
        tag: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        MstIndexStore::hash_delete(self, repo, index_name, tag, rkey)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn unhex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let &[hi, lo] = pair else {
                return None;
            };
            Some((unhex_nibble(hi)? << 4) | unhex_nibble(lo)?)
        })
        .collect()
}

fn decode_reverse_keys(bytes: &[u8]) -> Result<Vec<Vec<u8>>, DatumError> {
    let mut offset = 0usize;
    let mut keys = Vec::new();
    while offset < bytes.len() {
        let header_end = offset
            .checked_add(8)
            .ok_or_else(|| DatumError::InvalidArgument("reverse length overflow".to_owned()))?;
        let header = bytes.get(offset..header_end).ok_or_else(|| {
            DatumError::InvalidArgument(format!("truncated reverse length at {offset}"))
        })?;
        let mut length = [0u8; 8];
        length.copy_from_slice(header);
        let Ok(length) = usize::try_from(u64::from_be_bytes(length)) else {
            return Err(DatumError::InvalidArgument(format!(
                "reverse length exceeds address space at {offset}"
            )));
        };
        let end = header_end
            .checked_add(length)
            .ok_or_else(|| DatumError::InvalidArgument("reverse payload overflow".to_owned()))?;
        let key = bytes.get(header_end..end).ok_or_else(|| {
            DatumError::InvalidArgument(format!("truncated reverse payload at {offset}"))
        })?;
        keys.push(key.to_vec());
        offset = end;
    }
    Ok(keys)
}

fn encode_reverse_keys(keys: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for key in keys {
        out.extend_from_slice(&(key.len() as u64).to_be_bytes());
        out.extend_from_slice(key);
    }
    out
}

/// cursor バイト列を MST key 文字列に変換する。
fn cursor_to_mst_key(repo: &str, index_name: &str, cursor: &[u8]) -> Option<String> {
    let header: [u8; 8] = cursor.get(..8)?.try_into().ok()?;
    let end = 8usize.checked_add(usize::try_from(u64::from_be_bytes(header)).ok()?)?;
    let index_key = cursor.get(8..end)?;
    let rkey = std::str::from_utf8(cursor.get(end..)?).ok()?;
    Some(MstIndexStore::make_forward_key(
        repo, index_name, index_key, rkey,
    ))
}

/// forward key のバイト表現 (cursor として使う) を構築する。
/// 索引値の u64 byte 長、索引値、レコード鍵の順に保存する。
pub fn make_cursor(index_key: &[u8], rkey: &str) -> Vec<u8> {
    let mut cursor = Vec::new();
    cursor.extend_from_slice(&(index_key.len() as u64).to_be_bytes());
    cursor.extend_from_slice(index_key);
    cursor.extend_from_slice(rkey.as_bytes());
    cursor
}

impl MstIndexStore {
    pub fn root(&self) -> Option<&Cid> {
        self.root.as_ref()
    }
    pub fn record_source(&self, repo: &str, collection: &str, rkey: &str) -> Option<&Cid> {
        self.record_sources
            .get(&(repo.to_owned(), collection.to_owned(), rkey.to_owned()))
    }
    pub fn query_indexed(
        &self,
        query: &IndexQuery,
        requested: Option<&Cid>,
    ) -> Result<crate::snapshot::IndexedQueryResult, DatumError> {
        let source = self
            .indexed_revision(&query.repo)?
            .ok_or(DatumError::Snapshot(
                crate::snapshot::SnapshotCondition::MissingSource,
            ))?;
        let schema = source
            .schemas()
            .iter()
            .find(|schema| schema.index() == query.index_name)
            .cloned()
            .ok_or(DatumError::Snapshot(
                crate::snapshot::SnapshotCondition::SchemaMismatch,
            ))?;
        let freshness = match requested {
            Some(cid) if cid != source.commit() => crate::snapshot::Freshness::Stale {
                requested: cid.clone(),
            },
            _ => crate::snapshot::Freshness::Current,
        };
        Ok(crate::snapshot::IndexedQueryResult {
            entries: self.query(query)?,
            source,
            schema,
            freshness,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO: &str = "did:plc:test";

    #[test]
    fn insert_query_roundtrip() {
        let mut store = MstIndexStore::new();

        store.insert(REPO, "by-author", b"alice", "rk1").unwrap();
        store.insert(REPO, "by-author", b"bob", "rk2").unwrap();
        store.insert(REPO, "by-author", b"alice", "rk3").unwrap();

        let results = store
            .query(&IndexQuery {
                repo: REPO.to_string(),
                index_name: "by-author".to_string(),
                prefix: Some(b"alice".to_vec()),
                cursor: None,
                limit: 100,
                reverse: false,
            })
            .unwrap();

        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|e| e.index_key == b"alice"));
        let rkeys: Vec<&str> = results.iter().map(|e| e.rkey.as_str()).collect();
        assert!(rkeys.contains(&"rk1"));
        assert!(rkeys.contains(&"rk3"));
    }

    #[test]
    fn cursor_pagination() {
        let mut store = MstIndexStore::new();

        store.insert(REPO, "idx", b"a", "rk1").unwrap();
        store.insert(REPO, "idx", b"b", "rk2").unwrap();
        store.insert(REPO, "idx", b"c", "rk3").unwrap();

        let page1 = store
            .query(&IndexQuery {
                repo: REPO.to_string(),
                index_name: "idx".to_string(),
                prefix: None,
                cursor: None,
                limit: 2,
                reverse: false,
            })
            .unwrap();
        assert_eq!(page1.len(), 2);
        assert_eq!(page1[0].rkey, "rk1");
        assert_eq!(page1[1].rkey, "rk2");

        let last_cursor = make_cursor(&page1[1].index_key, &page1[1].rkey);
        let page2 = store
            .query(&IndexQuery {
                repo: REPO.to_string(),
                index_name: "idx".to_string(),
                prefix: None,
                cursor: Some(last_cursor),
                limit: 2,
                reverse: false,
            })
            .unwrap();
        assert_eq!(page2.len(), 1);
        assert_eq!(page2[0].rkey, "rk3");
    }

    #[test]
    fn delete_removes_entries() {
        let mut store = MstIndexStore::new();

        store.insert(REPO, "idx", b"key", "rk1").unwrap();
        store.insert(REPO, "idx", b"key", "rk2").unwrap();

        store.delete(REPO, "idx", "rk1").unwrap();

        let results = store
            .query(&IndexQuery {
                repo: REPO.to_string(),
                index_name: "idx".to_string(),
                prefix: None,
                cursor: None,
                limit: 100,
                reverse: false,
            })
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].rkey, "rk2");
    }

    #[test]
    fn reverse_query() {
        let mut store = MstIndexStore::new();

        store.insert(REPO, "idx", b"a", "rk1").unwrap();
        store.insert(REPO, "idx", b"b", "rk2").unwrap();
        store.insert(REPO, "idx", b"c", "rk3").unwrap();

        let results = store
            .query(&IndexQuery {
                repo: REPO.to_string(),
                index_name: "idx".to_string(),
                prefix: None,
                cursor: None,
                limit: 100,
                reverse: true,
            })
            .unwrap();
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].rkey, "rk3");
        assert_eq!(results[1].rkey, "rk2");
        assert_eq!(results[2].rkey, "rk1");
    }

    #[test]
    fn empty_index_query() {
        let store = MstIndexStore::new();

        let results = store
            .query(&IndexQuery {
                repo: REPO.to_string(),
                index_name: "nonexistent".to_string(),
                prefix: None,
                cursor: None,
                limit: 100,
                reverse: false,
            })
            .unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn multiple_index_keys_per_rkey() {
        let mut store = MstIndexStore::new();

        store.insert(REPO, "tags", b"rust", "rk1").unwrap();
        store.insert(REPO, "tags", b"wasm", "rk1").unwrap();

        let rust_results = store
            .query(&IndexQuery {
                repo: REPO.to_string(),
                index_name: "tags".to_string(),
                prefix: Some(b"rust".to_vec()),
                cursor: None,
                limit: 100,
                reverse: false,
            })
            .unwrap();
        assert_eq!(rust_results.len(), 1);
        assert_eq!(rust_results[0].rkey, "rk1");

        let wasm_results = store
            .query(&IndexQuery {
                repo: REPO.to_string(),
                index_name: "tags".to_string(),
                prefix: Some(b"wasm".to_vec()),
                cursor: None,
                limit: 100,
                reverse: false,
            })
            .unwrap();
        assert_eq!(wasm_results.len(), 1);
        assert_eq!(wasm_results[0].rkey, "rk1");

        store.delete(REPO, "tags", "rk1").unwrap();

        let all = store
            .query(&IndexQuery {
                repo: REPO.to_string(),
                index_name: "tags".to_string(),
                prefix: None,
                cursor: None,
                limit: 100,
                reverse: false,
            })
            .unwrap();
        assert!(all.is_empty());
    }

    #[test]
    fn clear_removes_all() {
        let mut store = MstIndexStore::new();

        store.insert(REPO, "idx", b"a", "rk1").unwrap();
        store.insert(REPO, "idx", b"b", "rk2").unwrap();

        store.clear(REPO, "idx").unwrap();

        let results = store
            .query(&IndexQuery {
                repo: REPO.to_string(),
                index_name: "idx".to_string(),
                prefix: None,
                cursor: None,
                limit: 100,
                reverse: false,
            })
            .unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn binary_reverse_keys_and_forward_reverse_pagination_preserve_the_same_set() {
        let repo = "repo\0/path";
        let index = "index\0/path";
        let rkey = "record\0/é";
        let mut store = MstIndexStore::new();
        let keys = vec![
            vec![],
            vec![0],
            vec![0, 0],
            vec![0, 255],
            vec![1],
            vec![255],
        ];
        for key in &keys {
            store.insert(repo, index, key, rkey).unwrap();
        }
        assert_eq!(store.get_reverse_keys(repo, index, rkey).unwrap(), keys);
        for reverse in [false, true] {
            let mut observed = Vec::new();
            let mut cursor = None;
            for _ in 0..keys.len() + 1 {
                let page = store
                    .query(&IndexQuery {
                        repo: repo.to_owned(),
                        index_name: index.to_owned(),
                        prefix: None,
                        cursor,
                        limit: 1,
                        reverse,
                    })
                    .unwrap();
                if page.is_empty() {
                    break;
                }
                assert_eq!(page[0].rkey, rkey);
                cursor = Some(make_cursor(&page[0].index_key, &page[0].rkey));
                observed.push(page[0].index_key.clone());
            }
            let expected = if reverse {
                keys.iter().rev().cloned().collect::<Vec<_>>()
            } else {
                keys.clone()
            };
            assert_eq!(observed, expected);
        }
        store.delete(repo, index, rkey).unwrap();
        assert!(store
            .query(&IndexQuery {
                repo: repo.to_owned(),
                index_name: index.to_owned(),
                prefix: None,
                cursor: None,
                limit: 100,
                reverse: false,
            })
            .unwrap()
            .is_empty());
    }

    #[test]
    fn namespace_and_record_bytes_have_one_reversible_identity() {
        use crate::record_store::RecordStore;
        let mut store = MstIndexStore::new();
        store.put_record("a/b", "c", "d\0/e", &[0, 255]).unwrap();
        store.put_record("a", "b/c", "d\0/e", &[255, 0]).unwrap();
        assert_eq!(
            store.get_record("a/b", "c", "d\0/e").unwrap(),
            Some(vec![0, 255])
        );
        assert_eq!(
            store.get_record("a", "b/c", "d\0/e").unwrap(),
            Some(vec![255, 0])
        );
        store.delete_record("a/b", "c", "d\0/e").unwrap();
        assert_eq!(
            store.get_record("a", "b/c", "d\0/e").unwrap(),
            Some(vec![255, 0])
        );
        store.insert("a/b", "c", &[0, 255], "rk\0").unwrap();
        store.insert("a", "b/c", &[0, 255], "rk\0").unwrap();
        store.clear("a/b", "c").unwrap();
        assert_eq!(
            store
                .query(&IndexQuery {
                    repo: "a".to_owned(),
                    index_name: "b/c".to_owned(),
                    prefix: None,
                    cursor: None,
                    limit: 10,
                    reverse: false,
                })
                .unwrap()
                .len(),
            1
        );
        store.hash_insert("a", "b/c", &[0, 255], "rk\0").unwrap();
        store.hash_insert("a", "b/c", &[0, 255], "rk\0").unwrap();
        assert_eq!(
            store.hash_get("a", "b/c", &[0, 255]).unwrap(),
            vec!["rk\0".to_owned()]
        );
    }

    #[test]
    fn malformed_cursor_and_reverse_lengths_return_failures() {
        let mut store = MstIndexStore::new();
        store.insert("repo", "index", &[0], "rk\0").unwrap();
        assert!(store
            .query(&IndexQuery {
                repo: "repo".to_owned(),
                index_name: "index".to_owned(),
                prefix: None,
                cursor: Some(vec![255; 8]),
                limit: 1,
                reverse: false,
            })
            .is_err());
        assert!(decode_reverse_keys(&[255; 8]).is_err());
        assert!(decode_reverse_keys(&[0; 7]).is_err());
        assert_eq!(
            decode_reverse_keys(&encode_reverse_keys(&[vec![], vec![0, 255]])).unwrap(),
            vec![vec![], vec![0, 255]]
        );
        assert!(store
            .query(&IndexQuery {
                repo: "repo".to_owned(),
                index_name: "index".to_owned(),
                prefix: None,
                cursor: None,
                limit: 0,
                reverse: true,
            })
            .unwrap()
            .is_empty());
    }

    #[test]
    fn mst_store_cursor_failure_names_condition() {
        use std::error::Error;
        let mut store = MstIndexStore::new();
        store.insert(REPO, "idx", b"a", "rk1").unwrap();
        let Err(error) = store.query(&IndexQuery {
            repo: REPO.to_owned(),
            index_name: "idx".to_owned(),
            prefix: None,
            cursor: Some(vec![255; 8]),
            limit: 1,
            reverse: false,
        }) else {
            panic!("invalid cursor must fail");
        };
        assert!(error.source().is_none());
        assert!(matches!(
            error,
            DatumError::InvalidArgument(ref condition)
                if condition == "invalid index cursor encoding"
        ));
    }

    #[test]
    fn mst_store_reverse_keys_failure_names_condition() {
        use std::error::Error;
        let mut store = MstIndexStore::new();
        let missing_cid =
            binary_cid_to_core(&compute_cid(Codec::Raw, b"missing-reverse-block").unwrap())
                .unwrap();
        let rev_key = MstIndexStore::make_reverse_key(REPO, "idx", "rk1");
        store.mst_insert(&rev_key, missing_cid.clone()).unwrap();
        let error = store.get_reverse_keys(REPO, "idx", "rk1").unwrap_err();
        assert!(error.source().is_none());
        let expected = format!("missing reverse block {}", missing_cid.as_str());
        assert!(matches!(
            error,
            DatumError::InvalidArgument(ref condition) if condition == &expected
        ));
    }
}
