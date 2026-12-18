// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet};

use neco_atproto_core::{Cid, Did, Handle};
use neco_atproto_sync::PdsEventAuthScope;

use crate::account::{authorize_account_event, AccountTransitionReceipt};
use crate::account_lifecycle::AccountAction;
use crate::hosting::HostingActionReceipt;
use crate::inactive_import::{
    InactiveImportCandidate, InactiveImportFailure, MissingBlobInventorySnapshot,
};
use crate::oauth::service::{collect_oauth_keys_from_entries, CollectedOAuthKeys};
use crate::persistent_state::{
    extract_account_handle, validate_head_local, verify_durable_repository_event,
    ActivationEventReceipt, DurableEvent, PendingPlcUpdate, PersistenceFailure, RepoHead,
    StoredNotification,
};
use crate::retention::{RepositoryRetention, RetentionOwner};
use crate::storage_ports::{
    BlobMeta, BlobRead, MetadataBatchOp, TABLE_ACCOUNTS, TABLE_ACCOUNT_DELETION_TOKENS,
    TABLE_ACCOUNT_TRANSITION_RECEIPTS, TABLE_ACTIVATION_EVENT_RECEIPTS, TABLE_BLOB_META,
    TABLE_DID_DOC_RECEIPTS, TABLE_HOSTING_ACTION_RECEIPTS, TABLE_INACTIVE_IMPORT_CANDIDATES,
    TABLE_MISSING_BLOB_SNAPSHOTS, TABLE_NOTIFICATIONS, TABLE_OAUTH_AUTH_CODES,
    TABLE_OAUTH_PAR_REQUESTS, TABLE_OAUTH_TOKENS, TABLE_PENDING_PLC_UPDATES, TABLE_REPO_HEADS,
    TABLE_REPO_RETENTION, TABLE_SESSIONS,
};
use crate::write_transaction::event::{materialize_events, EventDraft, EventDraftKind};
use crate::write_transaction::failure::{Decision, Outcome};
use crate::write_transaction::plan::BatchPlan;
use crate::write_transaction::view::TransactionView;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RepositoryCommitRefusal {
    StaleHead,
}

#[derive(Debug, Clone)]
pub(crate) struct RepositoryCommitDraftIntent {
    pub(crate) did: Did,
    pub(crate) expected_head: Option<String>,
    pub(crate) new_head: RepoHead,
    pub(crate) block_cids: BTreeSet<String>,
    pub(crate) blobs: BTreeMap<String, usize>,
    pub(crate) notifications: BTreeMap<String, Vec<StoredNotification>>,
    pub(crate) event_draft: EventDraft,
}

#[derive(Debug, Clone)]
pub(crate) struct RepositoryCommitPrebuiltIntent {
    pub(crate) did: Did,
    pub(crate) expected_head: Option<String>,
    pub(crate) new_head: RepoHead,
    pub(crate) block_cids: BTreeSet<String>,
    pub(crate) blobs: BTreeMap<String, usize>,
    pub(crate) notifications: BTreeMap<String, Vec<StoredNotification>>,
    pub(crate) event: DurableEvent,
}

#[derive(Debug, Clone)]
pub(crate) struct AccountTransitionIntent {
    pub(crate) did: Did,
    pub(crate) handle: Handle,
    pub(crate) receipt: AccountTransitionReceipt,
    pub(crate) account_bytes: Vec<u8>,
    pub(crate) account_observation_revision: u64,
    pub(crate) lifecycle_revision: u64,
    pub(crate) server_did: Did,
    pub(crate) pds_endpoint: String,
    pub(crate) sequenced_at: String,
    pub(crate) account_event_capability_identity: String,
    pub(crate) activation_commit: Option<AccountActivationCommitDraft>,
}

#[derive(Debug, Clone)]
pub(crate) struct AccountActivationCommitDraft {
    pub(crate) public_sync_capability_identity: String,
    pub(crate) revision: String,
    pub(crate) payload: Vec<u8>,
    pub(crate) ops: Vec<neco_atproto_repo::RepoOp>,
    pub(crate) commit_cid: Cid,
    pub(crate) previous_commit_cid: Option<Cid>,
}

#[derive(Debug, Clone)]
pub(crate) struct AccountTransitionOutcome {
    pub(crate) events: Vec<DurableEvent>,
    pub(crate) activation_receipt: Option<ActivationEventReceipt>,
}

#[derive(Debug, Clone)]
pub(crate) struct IdentityEventIntent {
    pub(crate) did: Did,
    pub(crate) expected_cid: String,
    pub(crate) expected_operation: serde_json::Value,
    pub(crate) authority_receipt: Vec<u8>,
    pub(crate) event_draft: EventDraft,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IdentityEventRefusal {
    PendingMissing,
    PendingMismatch,
}

#[derive(Debug, Clone)]
pub(crate) struct InactiveImportCommitIntent {
    pub(crate) did: Did,
    pub(crate) candidate: InactiveImportCandidate,
    pub(crate) snapshot: MissingBlobInventorySnapshot,
}

#[derive(Debug, Clone)]
pub(crate) struct InactiveBlobRegisterIntent {
    pub(crate) did: Did,
    pub(crate) cid: String,
    pub(crate) byte_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InactiveImportRefusal {
    CandidateMissing,
    BlobNotReferenced,
    OwnershipReplacementFailed,
}

fn encode_json<T: serde::Serialize>(
    value: &T,
    op: &'static str,
    subject: &str,
) -> Result<Vec<u8>, PersistenceFailure> {
    serde_json::to_vec(value)
        .map_err(|err| PersistenceFailure::decode_with_source(op, subject, err))
}

#[allow(clippy::too_many_arguments)]
fn build_repository_commit_ops(
    view: &TransactionView<'_>,
    did: &str,
    expected_head: Option<&str>,
    new_head: &RepoHead,
    block_cids: &BTreeSet<String>,
    blobs: &BTreeMap<String, usize>,
    notifications: &BTreeMap<String, Vec<StoredNotification>>,
) -> Result<Option<Vec<MetadataBatchOp>>, PersistenceFailure> {
    let old_head = match view.get_kv(TABLE_REPO_HEADS, did)? {
        Some(bytes) => {
            let parsed: RepoHead = serde_json::from_slice(&bytes).map_err(|err| {
                PersistenceFailure::decode_with_source("decode repo head", did, err)
            })?;
            Some(parsed)
        }
        None => None,
    };
    if old_head.as_ref().map(|head| head.commit_cid.as_str()) != expected_head {
        return Ok(None);
    }

    let read_only_blocks = view.blocks().as_read_only_store();
    validate_head_local(did, new_head, &read_only_blocks)?;

    let mut retention = match view.get_kv(TABLE_REPO_RETENTION, did)? {
        Some(bytes) => serde_json::from_slice::<RepositoryRetention>(&bytes).map_err(|err| {
            PersistenceFailure::decode_with_source("decode repository retention", did, err)
        })?,
        None => RepositoryRetention::default(),
    };
    retention.retain(
        RetentionOwner::PublishedRepository(did.to_owned()),
        block_cids.iter().cloned(),
        blobs.keys().cloned(),
    );

    let mut ops = Vec::new();
    for (cid, size) in blobs {
        let meta = BlobMeta {
            cid: cid.clone(),
            mime: "application/octet-stream".to_owned(),
            size: u64::try_from(*size)
                .map_err(|err| PersistenceFailure::io_with_source("convert blob size", cid, err))?,
        };
        ops.push(MetadataBatchOp::Put {
            table: TABLE_BLOB_META,
            key: cid.clone(),
            value: encode_json(&meta, "encode blob meta", cid)?,
        });
    }

    for (recipient_did, values) in notifications {
        if values.is_empty() {
            continue;
        }
        let mut updated = match view.get_kv(TABLE_NOTIFICATIONS, recipient_did)? {
            Some(bytes) => {
                serde_json::from_slice::<Vec<StoredNotification>>(&bytes).map_err(|err| {
                    PersistenceFailure::decode_with_source(
                        "decode notifications",
                        recipient_did,
                        err,
                    )
                })?
            }
            None => Vec::new(),
        };
        updated.extend(values.iter().cloned());
        ops.push(MetadataBatchOp::Put {
            table: TABLE_NOTIFICATIONS,
            key: recipient_did.clone(),
            value: encode_json(&updated, "encode notifications", recipient_did)?,
        });
    }

    ops.push(MetadataBatchOp::Put {
        table: TABLE_REPO_RETENTION,
        key: did.to_owned(),
        value: encode_json(&retention, "encode retention", did)?,
    });
    ops.push(MetadataBatchOp::Put {
        table: TABLE_REPO_HEADS,
        key: did.to_owned(),
        value: encode_json(new_head, "encode repo head", did)?,
    });

    Ok(Some(ops))
}

pub(crate) fn decide_repository_commit_draft(
    view: &TransactionView<'_>,
    intent: &RepositoryCommitDraftIntent,
) -> Result<Decision<DurableEvent, RepositoryCommitRefusal>, PersistenceFailure> {
    let Some(mut ops) = build_repository_commit_ops(
        view,
        intent.did.as_str(),
        intent.expected_head.as_deref(),
        &intent.new_head,
        &intent.block_cids,
        &intent.blobs,
        &intent.notifications,
    )?
    else {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(RepositoryCommitRefusal::StaleHead),
        });
    };

    let (_, mut events, event_ops) =
        materialize_events(view, std::slice::from_ref(&intent.event_draft))?;
    let event = events
        .pop()
        .ok_or_else(|| PersistenceFailure::LimitExceeded("materialized repository event absent"))?;
    ops.extend(event_ops);

    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(event),
    })
}

pub(crate) fn decide_repository_commit_prebuilt(
    view: &TransactionView<'_>,
    intent: &RepositoryCommitPrebuiltIntent,
) -> Result<Decision<DurableEvent, RepositoryCommitRefusal>, PersistenceFailure> {
    let read_only_blocks = view.blocks().as_read_only_store();
    verify_durable_repository_event(&intent.event, &read_only_blocks)?;

    let Some(mut ops) = build_repository_commit_ops(
        view,
        intent.did.as_str(),
        intent.expected_head.as_deref(),
        &intent.new_head,
        &intent.block_cids,
        &intent.blobs,
        &intent.notifications,
    )?
    else {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(RepositoryCommitRefusal::StaleHead),
        });
    };

    let event_identity = intent
        .event
        .identity()
        .map_err(PersistenceFailure::EventIdentity)?;
    let encoded_event =
        crate::event_codec::encode_event(&intent.event).map_err(PersistenceFailure::storage)?;
    let seq = intent.event.cursor();
    ops.push(MetadataBatchOp::AppendEvent {
        seq,
        identity: event_identity.clone(),
        bytes: encoded_event,
    });
    ops.push(MetadataBatchOp::PutEventIdentityIndex {
        identity: event_identity,
        seq,
    });

    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(intent.event.clone()),
    })
}

pub(crate) fn decide_account_transition(
    view: &TransactionView<'_>,
    intent: &AccountTransitionIntent,
) -> Result<Decision<AccountTransitionOutcome, ()>, PersistenceFailure> {
    let did = intent.did.as_str();
    let handle = extract_account_handle(&intent.account_bytes)?;
    let old_handle = view
        .get_kv(TABLE_ACCOUNTS, did)?
        .and_then(|bytes| extract_account_handle(&bytes).ok());

    let saved_receipt = view.get_kv(TABLE_DID_DOC_RECEIPTS, did)?.ok_or_else(|| {
        PersistenceFailure::decode("load authority receipt", did, "authority receipt is absent")
    })?;
    let mut authority: serde_json::Value =
        serde_json::from_slice(&saved_receipt).map_err(|err| {
            PersistenceFailure::decode_with_source("decode authority receipt", did, err)
        })?;
    let document_revision = authority
        .get("documentRevision")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            PersistenceFailure::decode(
                "decode authority receipt",
                did,
                "DID document revision is absent",
            )
        })?
        .to_owned();
    let authority_object = authority.as_object_mut().ok_or_else(|| {
        PersistenceFailure::decode(
            "decode authority receipt",
            did,
            "authority receipt is invalid",
        )
    })?;
    authority_object.insert(
        "accountObservationRevision".to_owned(),
        intent.account_observation_revision.into(),
    );
    authority_object.insert(
        "lifecycleRevision".to_owned(),
        intent.lifecycle_revision.into(),
    );
    let authority_receipt = encode_json(&authority, "encode authority receipt", did)?;

    let next = intent.receipt.availability();
    let account_draft = EventDraft {
        server_did: intent.server_did.clone(),
        pds_endpoint: intent.pds_endpoint.clone(),
        sequenced_at: intent.sequenced_at.clone(),
        auth_scope: PdsEventAuthScope::PublicSync {
            capability_identity: intent.account_event_capability_identity.clone(),
            declaration_revision: 1,
        },
        capability_identity: intent.account_event_capability_identity.clone(),
        creation_intent_id: None,
        kind: EventDraftKind::Account {
            did: intent.did.clone(),
            active: next.is_available(),
            status: next.status().map(|s| s.as_wire().to_owned()),
            observation_revision: next.receipt().observation_revision(),
        },
    };

    let drafts = if let Some(activation) = &intent.activation_commit {
        let public_sync_scope = PdsEventAuthScope::PublicSync {
            capability_identity: activation.public_sync_capability_identity.clone(),
            declaration_revision: 1,
        };
        vec![
            EventDraft {
                server_did: intent.server_did.clone(),
                pds_endpoint: intent.pds_endpoint.clone(),
                sequenced_at: intent.sequenced_at.clone(),
                auth_scope: public_sync_scope.clone(),
                capability_identity: activation.public_sync_capability_identity.clone(),
                creation_intent_id: None,
                kind: EventDraftKind::Identity {
                    did: intent.did.clone(),
                    handle: Some(intent.handle.clone()),
                    document_revision,
                },
            },
            account_draft,
            EventDraft {
                server_did: intent.server_did.clone(),
                pds_endpoint: intent.pds_endpoint.clone(),
                sequenced_at: intent.sequenced_at.clone(),
                auth_scope: public_sync_scope,
                capability_identity: activation.public_sync_capability_identity.clone(),
                creation_intent_id: None,
                kind: EventDraftKind::Repository {
                    did: intent.did.clone(),
                    kind: "#commit".to_owned(),
                    revision: activation.revision.clone(),
                    payload: activation.payload.clone(),
                    ops: activation.ops.clone(),
                    commit_cid: activation.commit_cid.clone(),
                    previous_commit_cid: activation.previous_commit_cid.clone(),
                },
            },
        ]
    } else {
        vec![account_draft]
    };

    let (_, events, event_ops) = materialize_events(view, &drafts)?;
    let account_event = events
        .iter()
        .find(|event| event.kind() == "#account")
        .ok_or_else(|| PersistenceFailure::inconsistent_journal("account event is absent"))?;

    let revoked_sessions = if matches!(intent.receipt.action(), AccountAction::Delete) {
        let mut sessions = BTreeMap::new();
        for hash in view.list_session_hashes_for_did(did)? {
            if let Some(bytes) = view.get_kv(TABLE_SESSIONS, &hash)? {
                sessions.insert(hash, bytes);
            }
        }
        sessions
    } else {
        BTreeMap::new()
    };

    let revoked_oauth = if !next.is_available() {
        let token_entries = view.list_kv(TABLE_OAUTH_TOKENS)?;
        let auth_code_entries = view.list_kv(TABLE_OAUTH_AUTH_CODES)?;
        let par_entries = view.list_kv(TABLE_OAUTH_PAR_REQUESTS)?;
        collect_oauth_keys_from_entries(&token_entries, &auth_code_entries, &par_entries, did)
            .map_err(PersistenceFailure::storage)?
    } else {
        CollectedOAuthKeys::default()
    };

    let mut receipt = intent.receipt.clone();
    let capability_identity =
        authorize_account_event(receipt.previous_availability(), receipt.availability())
            .map_err(|err| {
                PersistenceFailure::inconsistent_journal_with_source(
                    "account event authorization failed",
                    err,
                )
            })?
            .identity()
            .map_err(|err| {
                PersistenceFailure::inconsistent_journal_with_source(
                    "account event grant identity failed",
                    err,
                )
            })?;
    receipt
        .bind_publication(
            intent.account_bytes.clone(),
            authority_receipt.clone(),
            account_event,
            capability_identity,
            revoked_sessions.clone(),
        )
        .map_err(|err| {
            PersistenceFailure::inconsistent_journal_with_source(
                "account transition publication binding failed",
                err,
            )
        })?;

    let activation_receipt = if !receipt.previous_availability().is_available()
        && receipt.availability().is_available()
    {
        Some(ActivationEventReceipt::verify(
            &receipt,
            &authority_receipt,
            &events,
        )?)
    } else {
        None
    };

    let mut ops = Vec::new();
    if let Some(old_handle) = old_handle {
        if old_handle != handle {
            ops.push(MetadataBatchOp::DeleteHandleIndex {
                handle: old_handle,
                did: did.to_owned(),
            });
        }
    }
    ops.extend([
        MetadataBatchOp::Put {
            table: TABLE_ACCOUNTS,
            key: did.to_owned(),
            value: intent.account_bytes.clone(),
        },
        MetadataBatchOp::PutHandleIndex {
            handle,
            did: did.to_owned(),
        },
        MetadataBatchOp::Put {
            table: TABLE_DID_DOC_RECEIPTS,
            key: did.to_owned(),
            value: authority_receipt,
        },
        MetadataBatchOp::Put {
            table: TABLE_ACCOUNT_TRANSITION_RECEIPTS,
            key: receipt.request_identity().to_owned(),
            value: encode_json(&receipt, "encode account transition receipt", did)?,
        },
    ]);
    for session_key in revoked_sessions.keys() {
        ops.push(MetadataBatchOp::Delete {
            table: TABLE_SESSIONS,
            key: session_key.clone(),
        });
        ops.push(MetadataBatchOp::DeleteSessionIndex {
            did: did.to_owned(),
            token_hash: session_key.clone(),
        });
    }
    for token_key in revoked_oauth.token_keys {
        ops.push(MetadataBatchOp::Delete {
            table: TABLE_OAUTH_TOKENS,
            key: token_key,
        });
    }
    for code_key in revoked_oauth.auth_code_keys {
        ops.push(MetadataBatchOp::Delete {
            table: TABLE_OAUTH_AUTH_CODES,
            key: code_key,
        });
    }
    for par_key in revoked_oauth.par_keys {
        ops.push(MetadataBatchOp::Delete {
            table: TABLE_OAUTH_PAR_REQUESTS,
            key: par_key,
        });
    }
    if receipt.deletion_token_identity().is_some() {
        ops.push(MetadataBatchOp::Delete {
            table: TABLE_ACCOUNT_DELETION_TOKENS,
            key: did.to_owned(),
        });
    }
    if let Some(activation) = &activation_receipt {
        ops.push(MetadataBatchOp::Put {
            table: TABLE_ACTIVATION_EVENT_RECEIPTS,
            key: activation.transition_request_identity().to_owned(),
            value: encode_json(
                activation,
                "encode activation event receipt",
                activation.transition_request_identity(),
            )?,
        });
    }
    ops.extend(event_ops);

    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(AccountTransitionOutcome {
            events,
            activation_receipt,
        }),
    })
}

pub(crate) fn decide_identity_event(
    view: &TransactionView<'_>,
    intent: &IdentityEventIntent,
) -> Result<Decision<Vec<DurableEvent>, IdentityEventRefusal>, PersistenceFailure> {
    let did = intent.did.as_str();
    let Some(bytes) = view.get_kv(TABLE_PENDING_PLC_UPDATES, did)? else {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(IdentityEventRefusal::PendingMissing),
        });
    };
    let pending: PendingPlcUpdate = serde_json::from_slice(&bytes).map_err(|err| {
        PersistenceFailure::decode_with_source("decode pending plc update", did, err)
    })?;
    if pending.cid != intent.expected_cid || pending.operation != intent.expected_operation {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(IdentityEventRefusal::PendingMismatch),
        });
    }

    let (_, events, event_ops) =
        materialize_events(view, std::slice::from_ref(&intent.event_draft))?;

    let mut ops = vec![
        MetadataBatchOp::Delete {
            table: TABLE_PENDING_PLC_UPDATES,
            key: did.to_owned(),
        },
        MetadataBatchOp::Put {
            table: TABLE_DID_DOC_RECEIPTS,
            key: did.to_owned(),
            value: intent.authority_receipt.clone(),
        },
    ];
    ops.extend(event_ops);

    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(events),
    })
}

pub(crate) fn decide_hosting_receipt(
    _view: &TransactionView<'_>,
    receipt: &HostingActionReceipt,
) -> Result<Decision<(), ()>, PersistenceFailure> {
    receipt.validate().map_err(|err| {
        PersistenceFailure::decode_with_source(
            "validate hosting action receipt",
            receipt.action_identity(),
            err,
        )
    })?;
    let encoded = encode_json(
        receipt,
        "encode hosting action receipt",
        receipt.action_identity(),
    )?;
    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Put {
            table: TABLE_HOSTING_ACTION_RECEIPTS,
            key: receipt.action_identity().to_owned(),
            value: encoded,
        }]),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_inactive_import_commit(
    view: &TransactionView<'_>,
    intent: &InactiveImportCommitIntent,
) -> Result<Decision<(), InactiveImportRefusal>, PersistenceFailure> {
    let did = intent.did.as_str();
    let previous_identity = match view.get_kv(TABLE_INACTIVE_IMPORT_CANDIDATES, did)? {
        Some(bytes) => {
            let previous: InactiveImportCandidate =
                serde_json::from_slice(&bytes).map_err(|err| {
                    PersistenceFailure::decode_with_source(
                        "decode inactive import candidate",
                        did,
                        err,
                    )
                })?;
            Some(previous.identity().to_owned())
        }
        None => None,
    };

    let mut retention = match view.get_kv(TABLE_REPO_RETENTION, did)? {
        Some(bytes) => serde_json::from_slice::<RepositoryRetention>(&bytes).map_err(|err| {
            PersistenceFailure::decode_with_source("decode repository retention", did, err)
        })?,
        None => RepositoryRetention::default(),
    };
    if !retention.supersede_inactive_candidate(
        previous_identity.as_deref(),
        intent.candidate.identity(),
        intent.candidate.block_cids().cloned(),
        intent.candidate.blob_cids(),
    ) {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(InactiveImportRefusal::OwnershipReplacementFailed),
        });
    }

    let candidate_bytes = encode_json(&intent.candidate, "encode inactive import candidate", did)?;
    let snapshot_bytes = encode_json(&intent.snapshot, "encode missing blob snapshot", did)?;
    let retention_bytes = encode_json(&retention, "encode repository retention", did)?;

    Ok(Decision {
        writes: BatchPlan::new(vec![
            MetadataBatchOp::Put {
                table: TABLE_INACTIVE_IMPORT_CANDIDATES,
                key: did.to_owned(),
                value: candidate_bytes,
            },
            MetadataBatchOp::Put {
                table: TABLE_MISSING_BLOB_SNAPSHOTS,
                key: did.to_owned(),
                value: snapshot_bytes,
            },
            MetadataBatchOp::Put {
                table: TABLE_REPO_RETENTION,
                key: did.to_owned(),
                value: retention_bytes,
            },
        ]),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_inactive_blob_registration(
    view: &TransactionView<'_>,
    blobs_read: &dyn BlobRead,
    intent: &InactiveBlobRegisterIntent,
) -> Result<Decision<(), InactiveImportRefusal>, PersistenceFailure> {
    let did = intent.did.as_str();
    let Some(bytes) = view.get_kv(TABLE_INACTIVE_IMPORT_CANDIDATES, did)? else {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(InactiveImportRefusal::CandidateMissing),
        });
    };
    let mut candidate: InactiveImportCandidate = serde_json::from_slice(&bytes).map_err(|err| {
        PersistenceFailure::decode_with_source("decode inactive import candidate", did, err)
    })?;
    if !candidate
        .blob_cids()
        .any(|referenced| referenced == intent.cid)
    {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(InactiveImportRefusal::BlobNotReferenced),
        });
    }
    candidate.record_uploaded_blob(&intent.cid);
    let read_only_blocks = view.blocks().as_read_only_store();
    candidate
        .validate_with_read_stores(&read_only_blocks, blobs_read)
        .map_err(|err| map_inactive_failure_to_persistence(did, err))?;

    let blob_meta = BlobMeta {
        cid: intent.cid.clone(),
        mime: "application/octet-stream".to_owned(),
        size: intent.byte_len,
    };
    let meta_bytes = encode_json(&blob_meta, "encode blob meta", &intent.cid)?;
    let candidate_bytes = encode_json(&candidate, "encode inactive import candidate", did)?;

    Ok(Decision {
        writes: BatchPlan::new(vec![
            MetadataBatchOp::Put {
                table: TABLE_BLOB_META,
                key: intent.cid.clone(),
                value: meta_bytes,
            },
            MetadataBatchOp::Put {
                table: TABLE_INACTIVE_IMPORT_CANDIDATES,
                key: did.to_owned(),
                value: candidate_bytes,
            },
        ]),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_missing_blob_snapshot_put(
    _view: &TransactionView<'_>,
    did: &Did,
    snapshot: &MissingBlobInventorySnapshot,
) -> Result<Decision<(), ()>, PersistenceFailure> {
    let encoded = encode_json(snapshot, "encode missing blob snapshot", did.as_str())?;
    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Put {
            table: TABLE_MISSING_BLOB_SNAPSHOTS,
            key: did.as_str().to_owned(),
            value: encoded,
        }]),
        outcome: Outcome::Admit(()),
    })
}

fn map_inactive_failure_to_persistence(
    subject: &str,
    err: InactiveImportFailure,
) -> PersistenceFailure {
    PersistenceFailure::decode_with_source("validate inactive import candidate", subject, err)
}
