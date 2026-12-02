//! BGS chain bridge: consumer から呼ばれる。

use std::sync::{Arc, Mutex};

use neco_atproto_datum::store::IndexStore;
use neco_atproto_datum::MstIndexStore;
use neco_atproto_sync::decode::RepoOpMetadata;
use neco_atproto_sync::error::SyncError;

use crate::consumer::BgsConsumerHandler;

/// collection と rkey のペアの列。
pub(crate) type CollectionRecords = Vec<(String, String)>;

impl BgsConsumerHandler {
    /// repo と records を index に書き込む。
    pub(crate) fn put(&mut self, repo: &str, records: CollectionRecords) -> Result<(), SyncError> {
        let Some(index) = self.datum_index() else {
            return Ok(());
        };
        let index: Arc<Mutex<MstIndexStore>> = Arc::clone(index);
        let mut guard = index
            .lock()
            .map_err(|_| SyncError::WebSocketError("datum index lock poisoned".to_owned()))?;
        for (collection, rkey) in records {
            guard
                .insert(repo, &collection, collection.as_bytes(), &rkey)
                .map_err(|e| {
                    SyncError::WebSocketError(format!("datum index insert failed: {e:?}"))
                })?;
        }
        Ok(())
    }

    /// bgs.ingest_commit の ops ベース実装。CommitEvent.ops から更新する。
    /// CAR バイト列の再解析を回避し、create/update のみ追加する。
    pub(crate) fn ingest_commit_from_ops(
        &mut self,
        repo: &str,
        ops: &[RepoOpMetadata],
    ) -> Result<(), SyncError> {
        let records: CollectionRecords = ops
            .iter()
            .filter(|op| op.action() == "create" || op.action() == "update")
            .filter_map(|op| {
                let path = op.path();
                let slash = path.find('/')?;
                let collection = path[..slash].to_owned();
                let rkey = path[slash + 1..].to_owned();
                Some((collection, rkey))
            })
            .collect();
        self.put(repo, records)
    }
}
