use std::collections::{BTreeMap, BTreeSet};

use neco_atproto_core::Did;

use crate::persistent_state::{
    DurableEvent, PersistenceFailure, RepoHead, StoredBlock, StoredNotification,
};
use crate::store_adapter::{transaction_failure_to_persistence, PdsStoreAdapter};
use crate::write_transaction::repository::{
    decide_account_transition, decide_repository_commit_draft, decide_repository_commit_prebuilt,
    AccountTransitionIntent, AccountTransitionOutcome, RepositoryCommitDraftIntent,
    RepositoryCommitPrebuiltIntent, RepositoryCommitRefusal,
};
use crate::write_transaction::EventDraft;
use crate::write_transaction::{Operation, Outcome, TransactionTarget};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub enum CrashPoint {
    AfterPrepared,
    AfterHeadPublished,
    AfterEventAppended,
}

#[derive(Debug)]
pub enum PublishFailure {
    Persistence(PersistenceFailure),
    CrashInjected(CrashPoint),
    StaleHead,
}

impl std::fmt::Display for PublishFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Persistence(cause) => write!(f, "repository persistence failed: {cause}"),
            Self::CrashInjected(point) => {
                write!(f, "repository publication interrupted at {point:?}")
            }
            Self::StaleHead => f.write_str("repository head changed before publication"),
        }
    }
}

impl std::error::Error for PublishFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Persistence(cause) => Some(cause),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub struct RepositoryStore<'a> {
    adapter: &'a PdsStoreAdapter,
}

impl<'a> RepositoryStore<'a> {
    pub(crate) fn new(adapter: &'a PdsStoreAdapter) -> Self {
        Self { adapter }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish(
        &self,
        did: String,
        expected_head: Option<String>,
        new_head: RepoHead,
        blocks: BTreeMap<String, StoredBlock>,
        blobs: BTreeMap<String, Vec<u8>>,
        notifications: BTreeMap<String, Vec<StoredNotification>>,
        event: DurableEvent,
    ) -> Result<(), PublishFailure> {
        let did_obj = Did::new(&did).map_err(|err| {
            PublishFailure::Persistence(PersistenceFailure::decode_with_source(
                "parse repository did",
                &did,
                err,
            ))
        })?;
        self.adapter
            .write_blocks(&blocks)
            .map_err(PublishFailure::Persistence)?;
        let mut blob_sizes = BTreeMap::new();
        for (cid, bytes) in &blobs {
            self.adapter
                .put_blob_file(cid, bytes)
                .map_err(PublishFailure::Persistence)?;
            blob_sizes.insert(cid.clone(), bytes.len());
        }
        let block_cids: BTreeSet<String> = blocks.keys().cloned().collect();
        let intent = RepositoryCommitPrebuiltIntent {
            did: did_obj.clone(),
            expected_head,
            new_head,
            block_cids,
            blobs: blob_sizes,
            notifications,
            event,
        };
        let outcome = self
            .adapter
            .transact(
                Operation::RepositoryCommit,
                TransactionTarget::Repo(did_obj),
                |view| decide_repository_commit_prebuilt(view, &intent),
            )
            .map_err(|err| PublishFailure::Persistence(transaction_failure_to_persistence(err)))?;
        match outcome {
            Outcome::Admit(_) => Ok(()),
            Outcome::Refuse(RepositoryCommitRefusal::StaleHead) => Err(PublishFailure::StaleHead),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_delta(
        &self,
        did: String,
        expected_head: Option<String>,
        new_head: RepoHead,
        blocks: BTreeMap<String, StoredBlock>,
        blobs: BTreeMap<String, Vec<u8>>,
        notifications: BTreeMap<String, Vec<StoredNotification>>,
        event: DurableEvent,
    ) -> Result<(), PublishFailure> {
        self.publish(
            did,
            expected_head,
            new_head,
            blocks,
            blobs,
            notifications,
            event,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn publish_delta_draft(
        &self,
        did: Did,
        expected_head: Option<String>,
        new_head: RepoHead,
        blocks: BTreeMap<String, StoredBlock>,
        blobs: BTreeMap<String, Vec<u8>>,
        notifications: BTreeMap<String, Vec<StoredNotification>>,
        event_draft: EventDraft,
    ) -> Result<DurableEvent, PublishFailure> {
        self.adapter
            .write_blocks(&blocks)
            .map_err(PublishFailure::Persistence)?;
        let mut blob_sizes = BTreeMap::new();
        for (cid, bytes) in &blobs {
            self.adapter
                .put_blob_file(cid, bytes)
                .map_err(PublishFailure::Persistence)?;
            blob_sizes.insert(cid.clone(), bytes.len());
        }
        let block_cids: BTreeSet<String> = blocks.keys().cloned().collect();
        let intent = RepositoryCommitDraftIntent {
            did: did.clone(),
            expected_head,
            new_head,
            block_cids,
            blobs: blob_sizes,
            notifications,
            event_draft,
        };
        let outcome = self
            .adapter
            .transact(
                Operation::RepositoryCommit,
                TransactionTarget::Repo(did),
                |view| decide_repository_commit_draft(view, &intent),
            )
            .map_err(|err| PublishFailure::Persistence(transaction_failure_to_persistence(err)))?;
        match outcome {
            Outcome::Admit(event) => Ok(event),
            Outcome::Refuse(RepositoryCommitRefusal::StaleHead) => Err(PublishFailure::StaleHead),
        }
    }

    pub(crate) fn publish_account_transition(
        &self,
        intent: AccountTransitionIntent,
    ) -> Result<AccountTransitionOutcome, PublishFailure> {
        let did = intent.did.clone();
        let outcome = self
            .adapter
            .transact(
                Operation::AccountTransition,
                TransactionTarget::Account(did),
                |view| decide_account_transition(view, &intent),
            )
            .map_err(|err| PublishFailure::Persistence(transaction_failure_to_persistence(err)))?;
        match outcome {
            Outcome::Admit(result) => Ok(result),
            Outcome::Refuse(()) => Err(PublishFailure::Persistence(
                PersistenceFailure::inconsistent_journal("account transition unexpectedly refused"),
            )),
        }
    }
}
