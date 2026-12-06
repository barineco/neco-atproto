//! Persistent ownership of blocks and blobs held by the PDS.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RetentionOwner {
    PublishedRepository(String),
    PreparedRepositoryTransaction(String),
    InactiveImportCandidate(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositoryRetention {
    owners: BTreeSet<RetentionOwner>,
    bindings: BTreeSet<RetentionBinding>,
    completion_receipts: BTreeSet<(String, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct RetentionBinding {
    owner: RetentionOwner,
    object: RetainedObject,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum RetainedObject {
    Block(String),
    Blob(String),
}

impl RepositoryRetention {
    pub fn retain(
        &mut self,
        owner: RetentionOwner,
        blocks: impl IntoIterator<Item = String>,
        blobs: impl IntoIterator<Item = String>,
    ) {
        self.owners.insert(owner.clone());
        for block in blocks {
            self.bindings.insert(RetentionBinding {
                owner: owner.clone(),
                object: RetainedObject::Block(block),
            });
        }
        for blob in blobs {
            self.bindings.insert(RetentionBinding {
                owner: owner.clone(),
                object: RetainedObject::Blob(blob),
            });
        }
    }

    pub(crate) fn complete_repository_transaction(
        &mut self,
        journal: &crate::persistent_state::RepoTransactionJournal,
    ) -> Result<bool, neco_atproto_sync::PdsEventFailure> {
        if journal.stage != crate::persistent_state::JournalStage::EventAppended
            || journal.did != journal.new_head.did
            || journal.event.subject_revision() != journal.new_head.revision
            || journal
                .event
                .repository_receipt()
                .is_none_or(|receipt| receipt.subject_identity() != journal.new_head.commit_cid)
        {
            return Ok(false);
        }
        let transaction = RetentionOwner::PreparedRepositoryTransaction(journal.identity.clone());
        if !self.owners.contains(&transaction)
            || journal
                .block_cids
                .iter()
                .any(|cid| !self.retained_block(cid))
            || journal.blob_cids.iter().any(|cid| !self.retained_blob(cid))
        {
            return Ok(false);
        }
        let event_identity = journal.event.identity()?;
        self.remove_owner(&transaction);
        let published = RetentionOwner::PublishedRepository(journal.did.clone());
        match journal.retention_scope {
            crate::persistent_state::RetentionScope::FullClosure => {
                self.remove_owner(&published);
            }
            crate::persistent_state::RetentionScope::DeltaBlocks => {}
        }
        self.retain(
            published,
            journal.block_cids.iter().cloned(),
            journal.blob_cids.iter().cloned(),
        );
        self.completion_receipts
            .insert((event_identity, journal.event.cursor()));
        Ok(true)
    }

    pub fn retained_block(&self, cid: &str) -> bool {
        self.bindings
            .iter()
            .any(|binding| matches!(&binding.object, RetainedObject::Block(value) if value == cid))
    }

    pub(crate) fn supersede_inactive_candidate(
        &mut self,
        previous_identity: Option<&str>,
        next_identity: &str,
        blocks: impl IntoIterator<Item = String>,
        blobs: impl IntoIterator<Item = String>,
    ) -> bool {
        if next_identity.is_empty() {
            return false;
        }
        if let Some(previous_identity) = previous_identity {
            let previous = RetentionOwner::InactiveImportCandidate(previous_identity.to_owned());
            if !self.owners.contains(&previous) {
                return false;
            }
            self.remove_owner(&previous);
        }
        self.retain(
            RetentionOwner::InactiveImportCandidate(next_identity.to_owned()),
            blocks,
            blobs,
        );
        true
    }

    pub fn retained_blob(&self, cid: &str) -> bool {
        self.bindings
            .iter()
            .any(|binding| matches!(&binding.object, RetainedObject::Blob(value) if value == cid))
    }

    pub fn owners(&self) -> impl Iterator<Item = &RetentionOwner> {
        self.owners.iter()
    }

    pub fn block_delete_candidates<'a>(
        &'a self,
        inventory: impl IntoIterator<Item = &'a String>,
    ) -> Vec<String> {
        inventory
            .into_iter()
            .filter(|cid| !self.retained_block(cid))
            .cloned()
            .collect()
    }

    pub fn blob_delete_candidates<'a>(
        &'a self,
        inventory: impl IntoIterator<Item = &'a String>,
    ) -> Vec<String> {
        inventory
            .into_iter()
            .filter(|cid| !self.retained_blob(cid))
            .cloned()
            .collect()
    }

    fn remove_owner(&mut self, owner: &RetentionOwner) {
        self.owners.remove(owner);
        self.bindings.retain(|binding| &binding.owner != owner);
    }
}
