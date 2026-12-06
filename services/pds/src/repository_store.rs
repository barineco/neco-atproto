use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::persistent_state::{
    extract_account_handle, validate_head_local, verify_durable_repository_event,
    AccountJournalStage, AccountTransitionJournal, DurableEvent, JournalStage, PersistenceFailure,
    PersistentStateStore, RepoHead, RepoTransactionJournal, RetentionScope, StoredBlock,
    StoredNotification, JOURNAL_KEY_ACCOUNT, JOURNAL_KEY_REPO,
};
use crate::retention::RetentionOwner;
use crate::storage_ports::{
    MetadataBatchOp, TABLE_ACCOUNTS, TABLE_ACCOUNT_DELETION_TOKENS,
    TABLE_ACCOUNT_TRANSITION_RECEIPTS, TABLE_ACTIVATION_EVENT_RECEIPTS, TABLE_DID_DOC_RECEIPTS,
    TABLE_JOURNALS, TABLE_NOTIFICATIONS, TABLE_OAUTH_AUTH_CODES, TABLE_OAUTH_TOKENS,
    TABLE_REPO_HEADS, TABLE_REPO_RETENTION, TABLE_SESSIONS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

impl From<PersistenceFailure> for PublishFailure {
    fn from(value: PersistenceFailure) -> Self {
        Self::Persistence(value)
    }
}

impl From<crate::storage_ports::StorageError> for PublishFailure {
    fn from(value: crate::storage_ports::StorageError) -> Self {
        Self::Persistence(PersistenceFailure::from(value))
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
            PersistenceFailure::io(
                "lock persistent state",
                "repository_store",
                "repository persistent state mutex poisoned",
            )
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
        notifications: BTreeMap<String, Vec<StoredNotification>>,
        event: DurableEvent,
        crash_point: Option<CrashPoint>,
    ) -> Result<(), PublishFailure> {
        self.publish_with_scope(
            identity,
            did,
            expected_head,
            new_head,
            blocks,
            blobs,
            notifications,
            event,
            crash_point,
            RetentionScope::FullClosure,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn publish_delta(
        &mut self,
        identity: String,
        did: String,
        expected_head: Option<String>,
        new_head: RepoHead,
        blocks: BTreeMap<String, StoredBlock>,
        blobs: BTreeMap<String, Vec<u8>>,
        notifications: BTreeMap<String, Vec<StoredNotification>>,
        event: DurableEvent,
        crash_point: Option<CrashPoint>,
    ) -> Result<(), PublishFailure> {
        self.publish_with_scope(
            identity,
            did,
            expected_head,
            new_head,
            blocks,
            blobs,
            notifications,
            event,
            crash_point,
            RetentionScope::DeltaBlocks,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_with_scope(
        &mut self,
        identity: String,
        did: String,
        expected_head: Option<String>,
        new_head: RepoHead,
        blocks: BTreeMap<String, StoredBlock>,
        blobs: BTreeMap<String, Vec<u8>>,
        notifications: BTreeMap<String, Vec<StoredNotification>>,
        event: DurableEvent,
        crash_point: Option<CrashPoint>,
        retention_scope: RetentionScope,
    ) -> Result<(), PublishFailure> {
        let state = self.persistent()?;
        let old_head = state.get_repo_head(&did)?;
        if old_head.as_ref().map(|head| &head.commit_cid) != expected_head.as_ref() {
            return Err(PublishFailure::StaleHead);
        }
        let mut block_cids = BTreeSet::new();
        for (cid, block) in &blocks {
            state.write_block(cid, block)?;
            block_cids.insert(cid.clone());
        }
        let mut blob_cids = BTreeSet::new();
        for (cid, bytes) in &blobs {
            state.put_blob(cid, bytes, None)?;
            blob_cids.insert(cid.clone());
        }
        let mut journal = RepoTransactionJournal {
            identity,
            did: did.clone(),
            old_head: old_head.clone(),
            new_head: new_head.clone(),
            block_cids: block_cids.clone(),
            blob_cids: blob_cids.clone(),
            retention_scope,
            notifications: notifications.clone(),
            event: event.clone(),
            stage: JournalStage::Prepared,
        };
        journal.validate_with_stores(state.blocks(), state.blobs().as_ref())?;
        validate_head_local(&did, &new_head, state.blocks())?;
        verify_durable_repository_event(&event, state.blocks())?;

        let previous_retention = state.get_repository_retention(&did)?;
        let owner = RetentionOwner::PreparedRepositoryTransaction(journal.identity.clone());
        let mut retention = previous_retention.clone().unwrap_or_default();
        retention.retain(owner, block_cids.iter().cloned(), blob_cids.iter().cloned());

        let prepared_ops = vec![
            MetadataBatchOp::Put {
                table: TABLE_REPO_RETENTION,
                key: did.clone(),
                value: encode_json(&retention, "encode retention", &did)?,
            },
            MetadataBatchOp::Put {
                table: TABLE_JOURNALS,
                key: JOURNAL_KEY_REPO.to_owned(),
                value: encode_json(&journal, "encode repo journal", &journal.identity)?,
            },
        ];
        state.metadata().apply_batch(&prepared_ops)?;
        fail_at(crash_point, CrashPoint::AfterPrepared)?;

        journal.stage = JournalStage::Published;
        let mut previous_notifications = Vec::new();
        let mut publish_ops = Vec::new();
        for (recipient_did, values) in &notifications {
            if values.is_empty() {
                continue;
            }
            let existing = state.get_notifications(recipient_did)?;
            previous_notifications.push((recipient_did.clone(), existing.clone()));
            let mut updated = existing;
            updated.extend(values.iter().cloned());
            publish_ops.push(MetadataBatchOp::Put {
                table: TABLE_NOTIFICATIONS,
                key: recipient_did.clone(),
                value: encode_json(&updated, "encode notifications", recipient_did)?,
            });
        }
        publish_ops.push(MetadataBatchOp::Put {
            table: TABLE_REPO_HEADS,
            key: did.clone(),
            value: encode_json(&new_head, "encode repo head", &did)?,
        });
        publish_ops.push(MetadataBatchOp::Put {
            table: TABLE_JOURNALS,
            key: JOURNAL_KEY_REPO.to_owned(),
            value: encode_json(&journal, "encode repo journal", &journal.identity)?,
        });
        state.metadata().apply_batch(&publish_ops)?;
        fail_at(crash_point, CrashPoint::AfterHeadPublished)?;

        if let Err(err) = state.append_event(&event) {
            let mut rollback_ops = Vec::new();
            match &old_head {
                Some(prev) => {
                    rollback_ops.push(MetadataBatchOp::Put {
                        table: TABLE_REPO_HEADS,
                        key: did.clone(),
                        value: encode_json(prev, "encode repo head", &did)?,
                    });
                }
                None => {
                    rollback_ops.push(MetadataBatchOp::Delete {
                        table: TABLE_REPO_HEADS,
                        key: did.clone(),
                    });
                }
            }
            match &previous_retention {
                Some(prev) => {
                    rollback_ops.push(MetadataBatchOp::Put {
                        table: TABLE_REPO_RETENTION,
                        key: did.clone(),
                        value: encode_json(prev, "encode retention", &did)?,
                    });
                }
                None => {
                    rollback_ops.push(MetadataBatchOp::Delete {
                        table: TABLE_REPO_RETENTION,
                        key: did.clone(),
                    });
                }
            }
            for (recipient_did, prev) in &previous_notifications {
                if prev.is_empty() {
                    rollback_ops.push(MetadataBatchOp::Delete {
                        table: TABLE_NOTIFICATIONS,
                        key: recipient_did.clone(),
                    });
                } else {
                    rollback_ops.push(MetadataBatchOp::Put {
                        table: TABLE_NOTIFICATIONS,
                        key: recipient_did.clone(),
                        value: encode_json(prev, "encode notifications", recipient_did)?,
                    });
                }
            }
            rollback_ops.push(MetadataBatchOp::Delete {
                table: TABLE_JOURNALS,
                key: JOURNAL_KEY_REPO.to_owned(),
            });
            state.metadata().apply_batch(&rollback_ops)?;
            return Err(err.into());
        }
        journal.stage = JournalStage::EventAppended;
        state.put_repo_journal(&journal)?;
        fail_at(crash_point, CrashPoint::AfterEventAppended)?;

        if !retention
            .complete_repository_transaction(&journal)
            .map_err(PersistenceFailure::EventIdentity)?
        {
            return Err(PersistenceFailure::InconsistentJournal(
                "repository completion observation is inconsistent".to_owned(),
            )
            .into());
        }
        let completion_ops = vec![
            MetadataBatchOp::Put {
                table: TABLE_REPO_RETENTION,
                key: did.clone(),
                value: encode_json(&retention, "encode retention", &did)?,
            },
            MetadataBatchOp::Delete {
                table: TABLE_JOURNALS,
                key: JOURNAL_KEY_REPO.to_owned(),
            },
        ];
        state.metadata().apply_batch(&completion_ops)?;
        Ok(())
    }

    pub fn publish_account_transition(
        &mut self,
        mut journal: AccountTransitionJournal,
    ) -> Result<(), PublishFailure> {
        let state = self.persistent()?;
        if state.get_account_journal()?.is_some() {
            return Err(PersistenceFailure::InconsistentJournal(
                "another account transition is prepared".to_owned(),
            )
            .into());
        }
        journal.set_stage(AccountJournalStage::Prepared);
        journal.validate()?;
        state.put_account_journal(&journal)?;

        let handle = extract_account_handle(journal.account_bytes())?;
        let old_handle = state
            .get_account(journal.did())?
            .and_then(|bytes| extract_account_handle(&bytes).ok());
        journal.set_stage(AccountJournalStage::Published);
        let mut ops = Vec::new();
        if let Some(old_handle) = old_handle {
            if old_handle != handle {
                ops.push(MetadataBatchOp::DeleteHandleIndex {
                    handle: old_handle,
                    did: journal.did().to_owned(),
                });
            }
        }
        ops.extend([
            MetadataBatchOp::Put {
                table: TABLE_ACCOUNTS,
                key: journal.did().to_owned(),
                value: journal.account_bytes().to_vec(),
            },
            MetadataBatchOp::PutHandleIndex {
                handle,
                did: journal.did().to_owned(),
            },
            MetadataBatchOp::Put {
                table: TABLE_DID_DOC_RECEIPTS,
                key: journal.did().to_owned(),
                value: journal.authority_receipt().to_vec(),
            },
            MetadataBatchOp::Put {
                table: TABLE_ACCOUNT_TRANSITION_RECEIPTS,
                key: journal.receipt().request_identity().to_owned(),
                value: encode_json(
                    journal.receipt(),
                    "encode account transition receipt",
                    journal.did(),
                )?,
            },
            MetadataBatchOp::Put {
                table: TABLE_JOURNALS,
                key: JOURNAL_KEY_ACCOUNT.to_owned(),
                value: encode_json(&journal, "encode account journal", journal.did())?,
            },
        ]);
        for (session_key, _) in journal.revoked_sessions() {
            ops.push(MetadataBatchOp::Delete {
                table: TABLE_SESSIONS,
                key: session_key.to_owned(),
            });
            ops.push(MetadataBatchOp::DeleteSessionIndex {
                did: journal.did().to_owned(),
                token_hash: session_key.to_owned(),
            });
        }
        for token_key in journal.revoked_oauth_tokens() {
            ops.push(MetadataBatchOp::Delete {
                table: TABLE_OAUTH_TOKENS,
                key: token_key.clone(),
            });
        }
        for code_key in journal.revoked_oauth_auth_codes() {
            ops.push(MetadataBatchOp::Delete {
                table: TABLE_OAUTH_AUTH_CODES,
                key: code_key.clone(),
            });
        }
        if journal.deletion_token_identity().is_some() {
            ops.push(MetadataBatchOp::Delete {
                table: TABLE_ACCOUNT_DELETION_TOKENS,
                key: journal.did().to_owned(),
            });
        }
        if let Some(receipt) = journal.activation_receipt() {
            ops.push(MetadataBatchOp::Put {
                table: TABLE_ACTIVATION_EVENT_RECEIPTS,
                key: receipt.transition_request_identity().to_owned(),
                value: encode_json(
                    receipt,
                    "encode activation event receipt",
                    receipt.transition_request_identity(),
                )?,
            });
        }
        state.metadata().apply_batch(&ops)?;

        for event in journal.events() {
            let event_identity = event
                .identity()
                .map_err(PersistenceFailure::EventIdentity)?;
            if state.find_event(&event_identity)?.is_none() {
                state.append_event(event)?;
            }
        }
        state.delete_account_journal()?;
        Ok(())
    }
}

fn encode_json<T: serde::Serialize>(
    value: &T,
    op: &'static str,
    subject: &str,
) -> Result<Vec<u8>, PersistenceFailure> {
    serde_json::to_vec(value)
        .map_err(|err| PersistenceFailure::decode_with_source(op, subject, err))
}

fn fail_at(requested: Option<CrashPoint>, current: CrashPoint) -> Result<(), PublishFailure> {
    if requested == Some(current) {
        return Err(PublishFailure::CrashInjected(current));
    }
    Ok(())
}
