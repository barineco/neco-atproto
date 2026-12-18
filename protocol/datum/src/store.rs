use crate::error::DatumError;
use crate::mst_store::MstIndexStore;
use crate::query::{IndexEntry, IndexQuery};
use std::sync::{Arc, Mutex};

/// secondary index の永続化インターフェース。
///
/// 書き込みメソッドは `&mut self` で定義し、呼び出し側で排他制御の責務を明確にする。
pub trait IndexStore: Send + Sync + crate::record_store::RecordStore {
    fn clear_repository_projection(&mut self, repo: &str) -> Result<(), DatumError>;
    fn candidate(&self) -> Result<Self, DatumError>
    where
        Self: Sized;
    fn replace_candidate(
        &mut self,
        candidate: Self,
        repo: &str,
        expected: Option<&crate::snapshot::IndexedRevision>,
    ) -> Result<(), DatumError>
    where
        Self: Sized;
    fn indexed_revision(
        &self,
        repo: &str,
    ) -> Result<Option<crate::snapshot::IndexedRevision>, DatumError>;
    fn set_indexed_revision(
        &mut self,
        revision: crate::snapshot::IndexedRevision,
    ) -> Result<(), DatumError>;
    fn set_record_source(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
        cid: neco_atproto_core::Cid,
    ) -> Result<(), DatumError>;
    fn delete_record_source(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<(), DatumError>;
    fn insert(
        &mut self,
        repo: &str,
        index_name: &str,
        key: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError>;
    fn delete(&mut self, repo: &str, index_name: &str, rkey: &str) -> Result<(), DatumError>;
    fn clear(&mut self, repo: &str, index_name: &str) -> Result<(), DatumError>;
    fn query(&self, query: &IndexQuery) -> Result<Vec<IndexEntry>, DatumError>;

    fn hash_insert(
        &mut self,
        repo: &str,
        index_name: &str,
        tag: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        let _ = (repo, index_name, tag, rkey);
        Err(DatumError::Unsupported(
            "hash_insert not supported".to_owned(),
        ))
    }

    fn hash_get(
        &self,
        repo: &str,
        index_name: &str,
        tag: &[u8],
    ) -> Result<Vec<String>, DatumError> {
        let _ = (repo, index_name, tag);
        Err(DatumError::Unsupported("hash_get not supported".to_owned()))
    }

    fn hash_delete(
        &mut self,
        repo: &str,
        index_name: &str,
        tag: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        let _ = (repo, index_name, tag, rkey);
        Err(DatumError::Unsupported(
            "hash_delete not supported".to_owned(),
        ))
    }
}

pub struct SharedIndexStore(pub Arc<Mutex<MstIndexStore>>);

impl IndexStore for SharedIndexStore {
    fn clear_repository_projection(&mut self, repo: &str) -> Result<(), DatumError> {
        lock_inner(&self.0)?.clear_repository_projection(repo)
    }
    fn candidate(&self) -> Result<Self, DatumError> {
        Ok(Self(Arc::new(Mutex::new(
            lock_inner(&self.0)?.candidate()?,
        ))))
    }
    fn replace_candidate(
        &mut self,
        candidate: Self,
        repo: &str,
        expected: Option<&crate::snapshot::IndexedRevision>,
    ) -> Result<(), DatumError> {
        let snapshot = lock_inner(&candidate.0)?.clone();
        let mut current = lock_inner(&self.0)?;
        current.replace_candidate(snapshot, repo, expected)
    }
    fn indexed_revision(
        &self,
        repo: &str,
    ) -> Result<Option<crate::snapshot::IndexedRevision>, DatumError> {
        lock_inner(&self.0)?.indexed_revision(repo)
    }
    fn set_indexed_revision(
        &mut self,
        revision: crate::snapshot::IndexedRevision,
    ) -> Result<(), DatumError> {
        lock_inner(&self.0)?.set_indexed_revision(revision)
    }
    fn set_record_source(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
        cid: neco_atproto_core::Cid,
    ) -> Result<(), DatumError> {
        lock_inner(&self.0)?.set_record_source(repo, collection, rkey, cid)
    }
    fn delete_record_source(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<(), DatumError> {
        lock_inner(&self.0)?.delete_record_source(repo, collection, rkey)
    }
    fn insert(
        &mut self,
        repo: &str,
        index_name: &str,
        key: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        lock_inner(&self.0)?.insert(repo, index_name, key, rkey)
    }

    fn delete(&mut self, repo: &str, index_name: &str, rkey: &str) -> Result<(), DatumError> {
        lock_inner(&self.0)?.delete(repo, index_name, rkey)
    }

    fn clear(&mut self, repo: &str, index_name: &str) -> Result<(), DatumError> {
        lock_inner(&self.0)?.clear(repo, index_name)
    }

    fn query(&self, query: &IndexQuery) -> Result<Vec<IndexEntry>, DatumError> {
        lock_inner(&self.0)?.query(query)
    }

    fn hash_insert(
        &mut self,
        repo: &str,
        index_name: &str,
        tag: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        lock_inner(&self.0)?.hash_insert(repo, index_name, tag, rkey)
    }

    fn hash_get(
        &self,
        repo: &str,
        index_name: &str,
        tag: &[u8],
    ) -> Result<Vec<String>, DatumError> {
        lock_inner(&self.0)?.hash_get(repo, index_name, tag)
    }

    fn hash_delete(
        &mut self,
        repo: &str,
        index_name: &str,
        tag: &[u8],
        rkey: &str,
    ) -> Result<(), DatumError> {
        lock_inner(&self.0)?.hash_delete(repo, index_name, tag, rkey)
    }
}

fn lock_inner(
    store: &Arc<Mutex<MstIndexStore>>,
) -> Result<std::sync::MutexGuard<'_, MstIndexStore>, DatumError> {
    match store.lock() {
        Ok(guard) => Ok(guard),
        Err(poisoned) => {
            drop(poisoned);
            Err(DatumError::Poisoned(
                "shared index store mutex poisoned".to_owned(),
            ))
        }
    }
}

impl crate::record_store::RecordStore for SharedIndexStore {
    fn put_record(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
        value: &[u8],
    ) -> Result<(), DatumError> {
        lock_inner(&self.0)?.put_record(repo, collection, rkey, value)
    }
    fn get_record(
        &self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<Option<Vec<u8>>, DatumError> {
        lock_inner(&self.0)?.get_record(repo, collection, rkey)
    }
    fn delete_record(
        &mut self,
        repo: &str,
        collection: &str,
        rkey: &str,
    ) -> Result<(), DatumError> {
        lock_inner(&self.0)?.delete_record(repo, collection, rkey)
    }
}

#[cfg(test)]
mod tests {
    use super::{IndexStore, SharedIndexStore};
    use crate::{DatumError, MstIndexStore};
    use std::sync::{Arc, Mutex};

    #[test]
    fn shared_index_store_reports_poison_as_error() {
        let shared = Arc::new(Mutex::new(MstIndexStore::new()));
        let clone = shared.clone();
        let _ = std::thread::spawn(move || {
            let _guard = clone.lock().expect("lock for poison");
            panic!("poison shared index store");
        })
        .join();

        let store = SharedIndexStore(shared);
        let error = store
            .query(&crate::query::IndexQuery {
                repo: "did:plc:test".to_owned(),
                index_name: "app.bsky.feed.post".to_owned(),
                prefix: None,
                cursor: None,
                limit: 10,
                reverse: false,
            })
            .err()
            .expect("poison should surface as DatumError");

        assert!(matches!(error, DatumError::Poisoned(_)));
    }

    #[test]
    fn store_lock_failure_names_condition() {
        use std::error::Error;
        let shared = Arc::new(Mutex::new(MstIndexStore::new()));
        let clone = shared.clone();
        let _ = std::thread::spawn(move || {
            let _guard = clone.lock().expect("lock for poison");
            panic!("poison shared index store");
        })
        .join();

        let Err(error) = super::lock_inner(&shared) else {
            panic!("poisoned store must fail");
        };
        assert!(error.source().is_none());
        assert!(matches!(
            error,
            DatumError::Poisoned(ref condition)
                if condition == "shared index store mutex poisoned"
        ));
    }
}
