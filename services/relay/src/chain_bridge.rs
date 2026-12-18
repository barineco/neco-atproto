//! BGS chain bridge: consumer から呼ばれる。

use std::sync::{Arc, Mutex};

use neco_atproto_datum::store::IndexStore;
use neco_atproto_datum::MstIndexStore;
use neco_atproto_sync::decode::RepoOpMetadata;

use crate::consumer::BgsConsumerHandler;
use crate::error::RelayFailure;

/// collection と rkey のペアの列。
pub(crate) type CollectionRecords = Vec<(String, String)>;

impl BgsConsumerHandler {
    /// repo と records を index に書き込む。
    pub(crate) fn put(
        &mut self,
        repo: &str,
        records: CollectionRecords,
    ) -> Result<(), RelayFailure> {
        let Some(index) = self.datum_index() else {
            return Ok(());
        };
        let index: Arc<Mutex<MstIndexStore>> = Arc::clone(index);
        let mut guard = match index.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                drop(poisoned);
                return Err(RelayFailure::IndexPoisoned);
            }
        };
        for (collection, rkey) in records {
            guard
                .insert(repo, &collection, collection.as_bytes(), &rkey)
                .map_err(|source| RelayFailure::DatumIndex { source })?;
        }
        Ok(())
    }

    /// bgs.ingest_commit の ops ベース実装。CommitEvent.ops から更新する。
    /// CAR バイト列の再解析を回避し、create/update のみ追加する。
    pub(crate) fn ingest_commit_from_ops(
        &mut self,
        repo: &str,
        ops: &[RepoOpMetadata],
    ) -> Result<(), RelayFailure> {
        let mut records = CollectionRecords::new();
        for op in ops {
            if op.action() != "create" && op.action() != "update" {
                continue;
            }
            let path = op.path();
            let Some((collection, rkey)) = path.split_once('/') else {
                return Err(RelayFailure::OperationPath {
                    path: path.to_owned(),
                });
            };
            records.push((collection.to_owned(), rkey.to_owned()));
        }
        self.put(repo, records)
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::sync::{Arc, Mutex};

    use neco_atproto_datum::error::DatumError;
    use neco_atproto_datum::MstIndexStore;
    use neco_atproto_sync::decode::RepoOpMetadata;

    use crate::consumer::BgsConsumerHandler;
    use crate::error::RelayFailure;
    use crate::state::build_bgs_event_bus;

    #[test]
    fn ingest_commit_failure_names_condition() {
        let bus = Arc::new(build_bgs_event_bus(8));
        let mut handler = BgsConsumerHandler::new(bus, None);
        let ops = vec![RepoOpMetadata::new("create", "noslash", None, None)];
        let error = handler
            .ingest_commit_from_ops("did:plc:relaytest", &ops)
            .expect_err("path without slash must fail");
        assert!(error.source().is_none());
        assert!(error
            .to_string()
            .contains("operation path has no collection separator"));
        assert!(matches!(
            error,
            RelayFailure::OperationPath { ref path } if path == "noslash"
        ));
    }

    #[test]
    fn chain_bridge_put_failure_names_condition() {
        let bus = Arc::new(build_bgs_event_bus(8));
        let index = Arc::new(Mutex::new(MstIndexStore::new()));
        let poison_target = Arc::clone(&index);
        let _ = std::thread::spawn(move || {
            let _guard = poison_target.lock().expect("lock for poison");
            panic!("poison datum index");
        })
        .join();
        let mut handler = BgsConsumerHandler::new(bus, Some(index));
        let error = handler
            .put(
                "did:plc:relaytest",
                vec![("app.bsky.feed.post".to_owned(), "rkey1".to_owned())],
            )
            .expect_err("poisoned index must fail");
        assert!(error.source().is_none());
        assert!(matches!(error, RelayFailure::IndexPoisoned));
    }

    #[test]
    fn chain_bridge_insert_failure_keeps_datum_source() {
        let error = RelayFailure::DatumIndex {
            source: DatumError::InvalidArgument("insert failure".to_owned()),
        };
        assert!(error
            .source()
            .and_then(|source| source.downcast_ref::<DatumError>())
            .is_some());
    }
}
