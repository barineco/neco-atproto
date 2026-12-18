// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::path::Path;

use crate::event_codec::encode_event;
use crate::migration::legacy_event_log::LegacyEventRecord;
use crate::persistent_state::{
    extract_account_handle, new_event_generation_identity, validate_head_local,
    verify_durable_repository_event, AccountJournalStage, AccountTransitionJournal, JournalStage,
    PersistenceFailure, RepoHead, RepoTransactionJournal, StoredNotification, JOURNAL_KEY_ACCOUNT,
    JOURNAL_KEY_REPO,
};
use crate::retention::RepositoryRetention;
use crate::storage_ports::{
    BlobRead, MetadataBatchOp, StorageState, KEY_EVENT_GENERATION_IDENTITY, KEY_SCHEMA_VERSION,
    KEY_STORAGE_STATE, TABLE_ACCOUNTS, TABLE_ACCOUNT_DELETION_TOKENS,
    TABLE_ACCOUNT_TRANSITION_RECEIPTS, TABLE_ACTIVATION_EVENT_RECEIPTS, TABLE_DID_DOC_RECEIPTS,
    TABLE_JOURNALS, TABLE_META, TABLE_NOTIFICATIONS, TABLE_OAUTH_AUTH_CODES,
    TABLE_OAUTH_PAR_REQUESTS, TABLE_OAUTH_TOKENS, TABLE_REPO_HEADS, TABLE_REPO_RETENTION,
    TABLE_SESSIONS,
};
use crate::write_transaction::failure::{Decision, Outcome, Refusal};
use crate::write_transaction::plan::BatchPlan;
use crate::write_transaction::view::TransactionView;

pub(crate) fn encode_storage_state(state: &StorageState) -> Result<Vec<u8>, PersistenceFailure> {
    serde_json::to_vec(state).map_err(|err| {
        PersistenceFailure::decode_with_source("encode storage state", KEY_STORAGE_STATE, err)
    })
}

pub(crate) fn build_migration_chunk_ops(
    records: &[LegacyEventRecord],
    next_state: &StorageState,
) -> Result<Vec<MetadataBatchOp>, PersistenceFailure> {
    let mut ops = Vec::with_capacity(records.len().saturating_mul(2).saturating_add(1));
    for record in records {
        ops.push(MetadataBatchOp::ImportEvent {
            seq: record.seq,
            identity: record.identity.clone(),
            bytes: record.encoded_bytes.clone(),
        });
        ops.push(MetadataBatchOp::PutEventIdentityIndex {
            identity: record.identity.clone(),
            seq: record.seq,
        });
    }
    ops.push(MetadataBatchOp::Put {
        table: TABLE_META,
        key: KEY_STORAGE_STATE.to_owned(),
        value: encode_storage_state(next_state)?,
    });
    Ok(ops)
}

pub(crate) fn build_migration_completion_ops(
    final_state: &StorageState,
) -> Result<Vec<MetadataBatchOp>, PersistenceFailure> {
    Ok(vec![
        MetadataBatchOp::Put {
            table: TABLE_META,
            key: KEY_STORAGE_STATE.to_owned(),
            value: encode_storage_state(final_state)?,
        },
        MetadataBatchOp::Delete {
            table: TABLE_META,
            key: KEY_SCHEMA_VERSION.to_owned(),
        },
    ])
}

pub(crate) fn decide_event_generation(
    view: &TransactionView<'_>,
    label: &Path,
) -> Result<Decision<String, Refusal>, PersistenceFailure> {
    let current = view.event_generation_identity()?;
    if !current.is_empty() {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Admit(current),
        });
    }
    let generation = match view.list_events_since(0, 1)?.into_iter().next() {
        Some(event) => event.generation_identity().to_owned(),
        None => new_event_generation_identity(label)?,
    };
    let ops = vec![MetadataBatchOp::Put {
        table: TABLE_META,
        key: KEY_EVENT_GENERATION_IDENTITY.to_owned(),
        value: generation.as_bytes().to_vec(),
    }];
    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(generation),
    })
}

pub(crate) fn decide_migration_chunk(
    _view: &TransactionView<'_>,
    records: &[LegacyEventRecord],
    next_state: &StorageState,
) -> Result<Decision<(), Refusal>, PersistenceFailure> {
    let ops = build_migration_chunk_ops(records, next_state)?;
    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_migration_completion(
    _view: &TransactionView<'_>,
    final_state: &StorageState,
) -> Result<Decision<(), Refusal>, PersistenceFailure> {
    let ops = build_migration_completion_ops(final_state)?;
    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(()),
    })
}

fn wrap_journal_inconsistency(err: PersistenceFailure) -> PersistenceFailure {
    match err {
        PersistenceFailure::Io { .. }
        | PersistenceFailure::Database { .. }
        | PersistenceFailure::Storage(_)
        | PersistenceFailure::InconsistentJournal { .. } => err,
        other => PersistenceFailure::inconsistent_journal_with_source(
            "legacy journal state is inconsistent",
            other,
        ),
    }
}

fn append_repo_journal_ops(
    view: &TransactionView<'_>,
    blobs: &dyn BlobRead,
    bytes: &[u8],
    ops: &mut Vec<MetadataBatchOp>,
) -> Result<(), PersistenceFailure> {
    let journal: RepoTransactionJournal = serde_json::from_slice(bytes).map_err(|err| {
        PersistenceFailure::inconsistent_journal_with_source("decode repo journal", err)
    })?;
    let read_only_blocks = view.blocks().as_read_only_store();
    journal
        .validate_with_readers(&read_only_blocks, blobs)
        .map_err(wrap_journal_inconsistency)?;
    validate_head_local(&journal.did, &journal.new_head, &read_only_blocks)
        .map_err(wrap_journal_inconsistency)?;
    verify_durable_repository_event(&journal.event, &read_only_blocks)
        .map_err(wrap_journal_inconsistency)?;

    let current_head: Option<RepoHead> = match view.get_kv(TABLE_REPO_HEADS, &journal.did)? {
        Some(head_bytes) => serde_json::from_slice(&head_bytes)
            .map(Some)
            .map_err(|err| {
                PersistenceFailure::decode_with_source("decode repo head", &journal.did, err)
            })?,
        None => None,
    };
    let old_matches = current_head.as_ref() == journal.old_head.as_ref();
    let new_matches = current_head.as_ref() == Some(&journal.new_head);
    let event_identity = journal
        .event
        .identity()
        .map_err(PersistenceFailure::EventIdentity)?;
    let event_present = view.find_event(&event_identity)?.is_some();
    let stage_matches = match journal.stage {
        JournalStage::Prepared => old_matches && !event_present,
        JournalStage::Published => new_matches,
        JournalStage::EventAppended => new_matches && event_present,
    };
    if !stage_matches {
        return Err(PersistenceFailure::inconsistent_journal(
            "journal stage differs from published head or event",
        ));
    }

    if !event_present {
        let encoded_event = encode_event(&journal.event).map_err(PersistenceFailure::storage)?;
        ops.push(MetadataBatchOp::AppendEvent {
            seq: journal.event.cursor(),
            identity: event_identity.clone(),
            bytes: encoded_event,
        });
        ops.push(MetadataBatchOp::PutEventIdentityIndex {
            identity: event_identity,
            seq: journal.event.cursor(),
        });
    }

    let mut retention: RepositoryRetention = match view
        .get_kv(TABLE_REPO_RETENTION, &journal.did)?
    {
        Some(ret_bytes) => serde_json::from_slice(&ret_bytes).map_err(|err| {
            PersistenceFailure::decode_with_source("decode repository retention", &journal.did, err)
        })?,
        None => {
            return Err(PersistenceFailure::inconsistent_journal(
                "prepared transaction retention is absent",
            ));
        }
    };
    let mut completion_journal = journal.clone();
    completion_journal.stage = JournalStage::EventAppended;
    if !retention
        .complete_repository_transaction(&completion_journal)
        .map_err(PersistenceFailure::EventIdentity)?
    {
        return Err(PersistenceFailure::inconsistent_journal(
            "repository recovery completion observation is inconsistent",
        ));
    }

    for (recipient_did, values) in &journal.notifications {
        let mut existing: Vec<StoredNotification> = match view
            .get_kv(TABLE_NOTIFICATIONS, recipient_did)?
        {
            Some(notif_bytes) => serde_json::from_slice(&notif_bytes).map_err(|err| {
                PersistenceFailure::decode_with_source("decode notifications", recipient_did, err)
            })?,
            None => Vec::new(),
        };
        for item in values {
            if !existing.iter().any(|e| e.identity() == item.identity()) {
                existing.push(item.clone());
            }
        }
        let encoded = serde_json::to_vec(&existing).map_err(|err| {
            PersistenceFailure::decode_with_source("encode notifications", recipient_did, err)
        })?;
        ops.push(MetadataBatchOp::Put {
            table: TABLE_NOTIFICATIONS,
            key: recipient_did.clone(),
            value: encoded,
        });
    }
    let head_bytes = serde_json::to_vec(&journal.new_head).map_err(|err| {
        PersistenceFailure::decode_with_source("encode repo head", &journal.did, err)
    })?;
    ops.push(MetadataBatchOp::Put {
        table: TABLE_REPO_HEADS,
        key: journal.did.clone(),
        value: head_bytes,
    });
    let retention_bytes = serde_json::to_vec(&retention).map_err(|err| {
        PersistenceFailure::decode_with_source("encode repository retention", &journal.did, err)
    })?;
    ops.push(MetadataBatchOp::Put {
        table: TABLE_REPO_RETENTION,
        key: journal.did.clone(),
        value: retention_bytes,
    });
    ops.push(MetadataBatchOp::Delete {
        table: TABLE_JOURNALS,
        key: JOURNAL_KEY_REPO.to_owned(),
    });
    Ok(())
}

fn append_account_journal_ops(
    view: &TransactionView<'_>,
    bytes: &[u8],
    ops: &mut Vec<MetadataBatchOp>,
) -> Result<(), PersistenceFailure> {
    let journal: AccountTransitionJournal = serde_json::from_slice(bytes).map_err(|err| {
        PersistenceFailure::inconsistent_journal_with_source("decode account journal", err)
    })?;
    if journal.receipt().declaration().is_some() {
        journal.validate().map_err(wrap_journal_inconsistency)?;
    } else {
        journal
            .validate_envelope()
            .map_err(wrap_journal_inconsistency)?;
        crate::account_lifecycle::legacy::migrate_validate_legacy_account_journal(&journal)
            .map_err(wrap_journal_inconsistency)?;
    }
    let current_account = view.get_kv(TABLE_ACCOUNTS, journal.did())?;
    let account_published = current_account.as_deref() == Some(journal.account_bytes());
    let mut event_published = true;
    for journal_event in journal.events() {
        let id = journal_event
            .identity()
            .map_err(PersistenceFailure::EventIdentity)?;
        if view.find_event(&id)?.is_none() {
            event_published = false;
            break;
        }
    }
    let valid_stage = match journal.stage() {
        AccountJournalStage::Prepared => !account_published && !event_published,
        AccountJournalStage::Published => account_published,
    };
    if !valid_stage {
        return Err(PersistenceFailure::inconsistent_journal(
            "account journal stage differs from account or event",
        ));
    }

    for event in journal.events() {
        let id = event
            .identity()
            .map_err(PersistenceFailure::EventIdentity)?;
        if view.find_event(&id)?.is_none() {
            let encoded_event = encode_event(event).map_err(PersistenceFailure::storage)?;
            ops.push(MetadataBatchOp::AppendEvent {
                seq: event.cursor(),
                identity: id.clone(),
                bytes: encoded_event,
            });
            ops.push(MetadataBatchOp::PutEventIdentityIndex {
                identity: id,
                seq: event.cursor(),
            });
        }
    }

    let handle =
        extract_account_handle(journal.account_bytes()).map_err(wrap_journal_inconsistency)?;
    let old_handle = current_account
        .as_deref()
        .and_then(|acct| extract_account_handle(acct).ok());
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
            value: serde_json::to_vec(journal.receipt()).map_err(|err| {
                PersistenceFailure::decode_with_source(
                    "encode account transition receipt",
                    journal.did(),
                    err,
                )
            })?,
        },
        MetadataBatchOp::Delete {
            table: TABLE_JOURNALS,
            key: JOURNAL_KEY_ACCOUNT.to_owned(),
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
    for par_key in journal.revoked_oauth_par_requests() {
        ops.push(MetadataBatchOp::Delete {
            table: TABLE_OAUTH_PAR_REQUESTS,
            key: par_key.clone(),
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
            value: serde_json::to_vec(receipt).map_err(|err| {
                PersistenceFailure::decode_with_source(
                    "encode activation event receipt",
                    receipt.transition_request_identity(),
                    err,
                )
            })?,
        });
    }
    Ok(())
}

pub(crate) fn decide_legacy_journal_completion(
    view: &TransactionView<'_>,
    blobs: &dyn BlobRead,
) -> Result<Decision<(), Refusal>, PersistenceFailure> {
    let repo_journal = view.get_kv(TABLE_JOURNALS, JOURNAL_KEY_REPO)?;
    let account_journal = view.get_kv(TABLE_JOURNALS, JOURNAL_KEY_ACCOUNT)?;
    if repo_journal.is_none() && account_journal.is_none() {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Admit(()),
        });
    }
    let mut ops = Vec::new();
    if let Some(bytes) = repo_journal.as_deref() {
        append_repo_journal_ops(view, blobs, bytes, &mut ops)?;
    }
    if let Some(bytes) = account_journal.as_deref() {
        append_account_journal_ops(view, bytes, &mut ops)?;
    }
    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(()),
    })
}
