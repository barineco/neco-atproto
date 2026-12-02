//! Durable repository transaction publication.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::persistent_state::{
    AccountJournalStage, AccountTransitionJournal, DurableEvent, JournalStage, PersistenceFailure,
    PersistentStateStore, RepoHead, RepoTransactionJournal, StoredBlock,
};
use crate::retention::RetentionOwner;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPoint {
    AfterPrepared,
    AfterHeadPublished,
    AfterEventAppended,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

impl From<PersistenceFailure> for PublishFailure {
    fn from(value: PersistenceFailure) -> Self {
        Self::Persistence(value)
    }
}

#[derive(Debug, Clone)]
pub struct RepositoryStore {
    state: Arc<Mutex<PersistentStateStore>>,
}

impl RepositoryStore {
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, PersistenceFailure> {
        Ok(Self {
            state: Arc::new(Mutex::new(PersistentStateStore::open(directory)?)),
        })
    }

    pub fn from_shared(state: Arc<Mutex<PersistentStateStore>>) -> Self {
        Self { state }
    }

    pub fn shared(&self) -> Arc<Mutex<PersistentStateStore>> {
        Arc::clone(&self.state)
    }

    pub fn persistent(&self) -> Result<MutexGuard<'_, PersistentStateStore>, PersistenceFailure> {
        self.state.lock().map_err(|_| {
            PersistenceFailure::Io("repository persistent state mutex poisoned".to_owned())
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish(
        &mut self,
        identity: String,
        did: String,
        expected_head: Option<String>,
        new_head: RepoHead,
        blocks: BTreeMap<String, StoredBlock>,
        blobs: BTreeMap<String, Vec<u8>>,
        notifications: BTreeMap<String, Vec<crate::persistent_state::StoredNotification>>,
        event: DurableEvent,
        crash_point: Option<CrashPoint>,
    ) -> Result<(), PublishFailure> {
        let mut state = self.persistent()?;
        let old_head = state.state().repo_heads.get(&did).cloned();
        if old_head.as_ref().map(|head| &head.commit_cid) != expected_head.as_ref() {
            return Err(PublishFailure::StaleHead);
        }
        let journal = RepoTransactionJournal {
            identity,
            did: did.clone(),
            old_head,
            new_head: new_head.clone(),
            blocks: blocks.clone(),
            blobs: blobs.clone(),
            notifications: notifications.clone(),
            event: event.clone(),
            stage: JournalStage::Prepared,
        };
        journal.validate()?;
        let owner = RetentionOwner::PreparedRepositoryTransaction(journal.identity.clone());
        let mut prepared = state.state().clone();
        prepared
            .repository_retention
            .entry(did.clone())
            .or_default()
            .retain(owner.clone(), blocks.keys().cloned(), blobs.keys().cloned());
        prepared.journal = Some(journal);
        state.replace(prepared)?;
        fail_at(crash_point, CrashPoint::AfterPrepared)?;

        let mut published = state.state().clone();
        published.repo_blocks.extend(blocks);
        published.blobs.extend(blobs);
        for (recipient_did, values) in notifications {
            published
                .notifications
                .entry(recipient_did)
                .or_default()
                .extend(values);
        }
        published.repo_heads.insert(did.clone(), new_head);
        if let Some(journal) = &mut published.journal {
            journal.stage = JournalStage::Published;
        }
        state.replace(published)?;
        fail_at(crash_point, CrashPoint::AfterHeadPublished)?;

        let mut appended = state.state().clone();
        appended.events.push(event);
        if let Some(journal) = &mut appended.journal {
            journal.stage = JournalStage::EventAppended;
        }
        let mut completed = appended.clone();
        let completed_journal = completed.journal.clone().ok_or_else(|| {
            PersistenceFailure::InconsistentJournal(
                "repository completion journal is absent".to_owned(),
            )
        })?;
        if !completed
            .repository_retention
            .entry(did.clone())
            .or_default()
            .complete_repository_transaction(&completed_journal)
            .map_err(PersistenceFailure::EventIdentity)?
        {
            return Err(PersistenceFailure::InconsistentJournal(
                "repository completion observation is inconsistent".to_owned(),
            )
            .into());
        }
        completed.journal = None;
        state.replace(appended)?;
        fail_at(crash_point, CrashPoint::AfterEventAppended)?;

        let _ = state.replace(completed);
        Ok(())
    }

    pub fn publish_account_transition(
        &mut self,
        mut journal: AccountTransitionJournal,
    ) -> Result<(), PublishFailure> {
        let mut state = self.persistent()?;
        if state.state().account_journal.is_some() {
            return Err(PersistenceFailure::InconsistentJournal(
                "another account transition is prepared".to_owned(),
            )
            .into());
        }
        journal.set_stage(AccountJournalStage::Prepared);
        journal.validate()?;
        let mut prepared = state.state().clone();
        prepared.account_journal = Some(journal.clone());
        state.replace(prepared)?;

        let mut published = state.state().clone();
        published
            .accounts
            .insert(journal.did().to_owned(), journal.account_bytes().to_vec());
        published.did_document_receipts.insert(
            journal.did().to_owned(),
            journal.authority_receipt().to_vec(),
        );
        for event in journal.events() {
            let event_identity = event
                .identity()
                .map_err(PersistenceFailure::EventIdentity)?;
            if crate::persistent_state::find_event(&published.events, &event_identity)?.is_none() {
                published.events.push(event.clone());
            }
        }
        published.account_transition_receipts.insert(
            journal.receipt().request_identity().to_owned(),
            journal.receipt().clone(),
        );
        for (session_key, _) in journal.revoked_sessions() {
            published.sessions.remove(session_key);
        }
        if journal.deletion_token_identity().is_some() {
            published.account_deletion_tokens.remove(journal.did());
        }
        if let Some(receipt) = journal.activation_receipt() {
            published.activation_event_receipts.insert(
                receipt.transition_request_identity().to_owned(),
                receipt.clone(),
            );
        }
        journal.set_stage(AccountJournalStage::Published);
        published.account_journal = Some(journal);
        state.replace(published)?;

        let mut completed = state.state().clone();
        completed.account_journal = None;
        state.replace(completed)?;
        Ok(())
    }
}

fn fail_at(requested: Option<CrashPoint>, current: CrashPoint) -> Result<(), PublishFailure> {
    if requested == Some(current) {
        return Err(PublishFailure::CrashInjected(current));
    }
    Ok(())
}
