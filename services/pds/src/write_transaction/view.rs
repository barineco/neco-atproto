// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

pub struct TransactionView<'a> {
    metadata: &'a dyn crate::storage_ports::PdsMetadataRead,
    blocks: crate::persistent_state::BlockReader,
}

use neco_atproto_core::Cid;

use crate::persistent_state::{BlockReader, DurableEvent, PersistenceFailure};
use crate::storage_ports::{MetadataTableStats, PdsMetadataRead, StorageReadMetrics};

#[allow(dead_code)]
impl<'a> TransactionView<'a> {
    pub(crate) fn new(metadata: &'a dyn PdsMetadataRead, blocks: BlockReader) -> Self {
        Self { metadata, blocks }
    }

    /// ```compile_fail,E0599
    /// fn inner(v: &neco_atproto_pds::write_transaction::TransactionView<'_>) { let _ = v.persistent(); }
    /// ```
    pub fn schema_version(&self) -> Result<u32, PersistenceFailure> {
        self.metadata
            .schema_version()
            .map_err(PersistenceFailure::storage)
    }

    pub fn event_generation_identity(&self) -> Result<String, PersistenceFailure> {
        self.metadata
            .event_generation_identity()
            .map_err(PersistenceFailure::storage)
    }

    /// ```compile_fail,E0599
    /// fn batch(v: &neco_atproto_pds::write_transaction::TransactionView<'_>) { let _ = v.apply_batch(&[]); }
    /// ```
    pub fn get_kv(
        &self,
        table: &'static str,
        key: &str,
    ) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        self.metadata
            .get_kv(table, key)
            .map_err(PersistenceFailure::storage)
    }

    pub fn list_kv(
        &self,
        table: &'static str,
    ) -> Result<Vec<(String, Vec<u8>)>, PersistenceFailure> {
        self.metadata
            .list_kv(table)
            .map_err(PersistenceFailure::storage)
    }

    pub fn resolve_handle(&self, handle: &str) -> Result<Option<String>, PersistenceFailure> {
        self.metadata
            .resolve_handle(handle)
            .map_err(PersistenceFailure::storage)
    }

    pub fn list_session_hashes_for_did(
        &self,
        did: &str,
    ) -> Result<Vec<String>, PersistenceFailure> {
        self.metadata
            .list_session_hashes_for_did(did)
            .map_err(PersistenceFailure::storage)
    }

    pub fn lookup_event_seq_by_identity(
        &self,
        identity: &str,
    ) -> Result<Option<u64>, PersistenceFailure> {
        self.metadata
            .lookup_event_seq_by_identity(identity)
            .map_err(PersistenceFailure::storage)
    }

    pub fn get_event_by_seq(&self, seq: u64) -> Result<Option<DurableEvent>, PersistenceFailure> {
        self.metadata
            .get_event_by_seq(seq)
            .map_err(PersistenceFailure::storage)
    }

    pub fn find_event(&self, identity: &str) -> Result<Option<DurableEvent>, PersistenceFailure> {
        self.metadata
            .find_event(identity)
            .map_err(PersistenceFailure::storage)
    }

    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub fn find_event_by_intent(
        &self,
        intent_id: &str,
        did: &str,
        kind: &str,
    ) -> Result<Option<DurableEvent>, PersistenceFailure> {
        let key = crate::persistent_state::intent_event_identity_key(intent_id, did, kind);
        let Some(event) = self.find_event(&key)? else {
            return Ok(None);
        };
        if event.creation_intent_id() == Some(intent_id)
            && event.kind() == kind
            && event
                .coverage()
                .repositories()
                .iter()
                .any(|entry| entry == did)
        {
            Ok(Some(event))
        } else {
            Ok(None)
        }
    }

    pub fn list_events_since(
        &self,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<DurableEvent>, PersistenceFailure> {
        self.metadata
            .list_events_since(after_seq, limit)
            .map_err(PersistenceFailure::storage)
    }

    pub fn all_events(&self) -> Result<Vec<DurableEvent>, PersistenceFailure> {
        self.metadata
            .all_events()
            .map_err(PersistenceFailure::storage)
    }

    /// ```compile_fail,E0599
    /// fn guard(v: &neco_atproto_pds::write_transaction::TransactionView<'_>) { let _ = v.lock(); }
    /// ```
    pub fn last_seq(&self) -> Result<u64, PersistenceFailure> {
        self.metadata
            .last_seq()
            .map_err(PersistenceFailure::storage)
    }

    pub fn event_read_count(&self) -> u64 {
        self.metadata.event_read_count()
    }

    pub fn read_metrics(&self) -> StorageReadMetrics {
        self.metadata.read_metrics()
    }

    pub fn inspect_stats(&self) -> Result<MetadataTableStats, PersistenceFailure> {
        self.metadata
            .inspect_stats()
            .map_err(PersistenceFailure::storage)
    }

    pub fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, PersistenceFailure> {
        self.blocks.read_block(cid)
    }

    /// ```compile_fail,E0599
    /// fn blk(v: &neco_atproto_pds::write_transaction::TransactionView<'_>) { let _ = v.blocks().write_block(loop {}, loop {}); }
    /// ```
    pub fn blocks(&self) -> &BlockReader {
        &self.blocks
    }
}
