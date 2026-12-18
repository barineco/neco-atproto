// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto_core::{Did, Handle};

use crate::persistent_state::{
    extract_account_handle, DurableEvent, PendingPlcGenesis, PersistenceFailure, RepoHead,
};
use crate::retention::{RepositoryRetention, RetentionOwner};
use crate::storage_ports::{
    MetadataBatchOp, TABLE_ACCOUNTS, TABLE_DID_DOC_RECEIPTS, TABLE_PENDING_PLC_GENESES,
    TABLE_REPO_HEADS, TABLE_REPO_RETENTION, TABLE_SIGNING_KEY_REFS,
};
use crate::write_transaction::event::{materialize_events, EventDraft};
use crate::write_transaction::failure::{Decision, Operation, Outcome, Provenanced, Refusal};
use crate::write_transaction::invite::{
    decide_invite_consumption, decide_reserved_invite_consumption, InviteConsumptionIntent,
};
use crate::write_transaction::plan::BatchPlan;
use crate::write_transaction::view::TransactionView;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InviteSettlement {
    None,
    Reserved {
        code: String,
    },
    Admit {
        presented: Option<String>,
        required: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccountCreationIntent {
    pub(crate) did: Did,
    pub(crate) handle: Handle,
    pub(crate) account_bytes: Vec<u8>,
    pub(crate) key_identity: String,
    pub(crate) authority_receipt: Vec<u8>,
    pub(crate) head: RepoHead,
    pub(crate) block_cids: Vec<String>,
    pub(crate) event_drafts: Vec<EventDraft>,
    pub(crate) invite_settlement: InviteSettlement,
    pub(crate) consumed_at: String,
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn decide_account_creation(
    view: &TransactionView<'_>,
    intent: &AccountCreationIntent,
) -> Result<Decision<Vec<DurableEvent>, Refusal>, PersistenceFailure> {
    let did = intent.did.as_str();
    let handle = intent.handle.as_str();

    if let Some(existing_bytes) = view.get_kv(TABLE_ACCOUNTS, did)? {
        let existing_handle = extract_account_handle(&existing_bytes)?;
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(Refusal::AccountExists {
                operation: Operation::AccountCreation,
                did: Provenanced::new(intent.did.clone(), "store_account.did"),
                existing_handle,
            }),
        });
    }

    if let Some(existing_did) = view.resolve_handle(handle)? {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(Refusal::HandleTaken {
                operation: Operation::AccountCreation,
                handle: Provenanced::new(intent.handle.clone(), "store_account.handle"),
                existing_did,
            }),
        });
    }

    let invite_ops = match &intent.invite_settlement {
        InviteSettlement::None => Vec::new(),
        InviteSettlement::Reserved { code } => {
            vec![decide_reserved_invite_consumption(view, code, did)?]
        }
        InviteSettlement::Admit {
            presented,
            required,
        } => {
            let invite_decision = decide_invite_consumption(
                view,
                &InviteConsumptionIntent {
                    operation: Operation::AccountCreation,
                    invite_code_required: *required,
                    invite_code: presented.clone(),
                    used_by: did.to_owned(),
                    used_at: intent.consumed_at.clone(),
                    code_source: "store_account.inviteCode",
                },
            )?;
            if let Outcome::Refuse(refusal) = invite_decision.outcome {
                return Ok(Decision {
                    writes: BatchPlan::empty(),
                    outcome: Outcome::Refuse(refusal),
                });
            }
            invite_decision.writes.ops().to_vec()
        }
    };

    let mut retention = match view.get_kv(TABLE_REPO_RETENTION, did)? {
        Some(bytes) => serde_json::from_slice::<RepositoryRetention>(&bytes).map_err(|err| {
            PersistenceFailure::decode_with_source("decode repository retention", did, err)
        })?,
        None => RepositoryRetention::default(),
    };
    retention.retain(
        RetentionOwner::PublishedRepository(did.to_owned()),
        intent.block_cids.iter().cloned(),
        std::iter::empty(),
    );

    let head_bytes = serde_json::to_vec(&intent.head)
        .map_err(|err| PersistenceFailure::decode_with_source("encode repo head", did, err))?;
    let retention_bytes = serde_json::to_vec(&retention).map_err(|err| {
        PersistenceFailure::decode_with_source("encode repository retention", did, err)
    })?;

    let (_, events, event_ops) = materialize_events(view, &intent.event_drafts)?;
    crate::core::pause_at(crate::core::PausePoint::ConfirmationSequenced);

    let mut ops = Vec::with_capacity(8 + invite_ops.len() + event_ops.len());
    ops.push(MetadataBatchOp::Put {
        table: TABLE_ACCOUNTS,
        key: did.to_owned(),
        value: intent.account_bytes.clone(),
    });
    ops.push(MetadataBatchOp::PutHandleIndex {
        handle: handle.to_owned(),
        did: did.to_owned(),
    });
    ops.push(MetadataBatchOp::Put {
        table: TABLE_SIGNING_KEY_REFS,
        key: did.to_owned(),
        value: intent.key_identity.as_bytes().to_vec(),
    });
    ops.push(MetadataBatchOp::Put {
        table: TABLE_DID_DOC_RECEIPTS,
        key: did.to_owned(),
        value: intent.authority_receipt.clone(),
    });
    ops.push(MetadataBatchOp::Put {
        table: TABLE_REPO_HEADS,
        key: did.to_owned(),
        value: head_bytes,
    });
    ops.push(MetadataBatchOp::Put {
        table: TABLE_REPO_RETENTION,
        key: did.to_owned(),
        value: retention_bytes,
    });
    ops.extend(invite_ops);

    for (key, bytes) in view.list_kv(TABLE_PENDING_PLC_GENESES)? {
        let pending: PendingPlcGenesis = serde_json::from_slice(&bytes).map_err(|err| {
            PersistenceFailure::decode_with_source("decode pending plc genesis", &key, err)
        })?;
        if pending.did == did {
            ops.push(MetadataBatchOp::Delete {
                table: TABLE_PENDING_PLC_GENESES,
                key: pending.handle,
            });
        }
    }

    ops.extend(event_ops);

    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(events),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistent_state::{PersistentStateStore, PlcGenesisStage};
    use crate::storage_ports::TABLE_HANDLE_INDEX;
    use crate::write_transaction::event::EventDraftKind;
    use crate::write_transaction::Refusal;
    use neco_atproto_sync::PdsEventAuthScope;

    fn sample_intent(did: &str, handle: &str) -> AccountCreationIntent {
        let did = Did::new(did).expect("did");
        let handle = Handle::new(handle).expect("handle");
        let account_bytes = serde_json::to_vec(&serde_json::json!({
            "did": did.as_str(),
            "handle": handle.as_str(),
            "passwordHash": "hash",
        }))
        .expect("account json");
        AccountCreationIntent {
            did: did.clone(),
            handle: handle.clone(),
            account_bytes,
            key_identity: "key-1".to_owned(),
            authority_receipt: b"{}".to_vec(),
            head: RepoHead {
                did: did.as_str().to_owned(),
                revision: "3jui7kd54zh2y".to_owned(),
                commit_cid: "bafyreigbtj4x7ip5legnfznufuopl4jaazrekfq2lak3hqdx22546l2k5q"
                    .to_owned(),
                reachable_blocks: Vec::new(),
            },
            block_cids: Vec::new(),
            event_drafts: vec![
                EventDraft {
                    server_did: Did::new("did:web:pds.example").expect("server did"),
                    pds_endpoint: "https://pds.example".to_owned(),
                    sequenced_at: "2026-10-15T10:00:00Z".to_owned(),
                    auth_scope: PdsEventAuthScope::PublicSync {
                        capability_identity: "cap-1".to_owned(),
                        declaration_revision: 1,
                    },
                    capability_identity: "cap-1".to_owned(),
                    creation_intent_id: None,
                    kind: EventDraftKind::Identity {
                        did: did.clone(),
                        handle: Some(handle),
                        document_revision: "1".to_owned(),
                    },
                },
                EventDraft {
                    server_did: Did::new("did:web:pds.example").expect("server did"),
                    pds_endpoint: "https://pds.example".to_owned(),
                    sequenced_at: "2026-10-15T10:00:00Z".to_owned(),
                    auth_scope: PdsEventAuthScope::PublicSync {
                        capability_identity: "cap-1".to_owned(),
                        declaration_revision: 1,
                    },
                    capability_identity: "cap-1".to_owned(),
                    creation_intent_id: None,
                    kind: EventDraftKind::Account {
                        did,
                        active: true,
                        status: None,
                        observation_revision: 1,
                    },
                },
            ],
            invite_settlement: InviteSettlement::None,
            consumed_at: "2026-10-15T10:00:00Z".to_owned(),
        }
    }

    #[test]
    fn decide_account_creation_rereads_account_and_handle_and_numbers_events() {
        let persistent = PersistentStateStore::in_memory().expect("in memory store");
        persistent
            .metadata_write()
            .set_event_generation_identity("gen-1")
            .expect("gen id");
        let pending = PendingPlcGenesis {
            did: "did:plc:alice".to_owned(),
            handle: "alice.test".to_owned(),
            pds_endpoint: "https://pds.example".to_owned(),
            rotation_did_key: "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme"
                .to_owned(),
            preparation_identity: "prep-1".to_owned(),
            repository_did_key: "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme"
                .to_owned(),
            signature: "sig".to_owned(),
            stage: PlcGenesisStage::KeyBound,
            bound_key_identity: Some("key-1".to_owned()),
            email: None,
            password_hash: "hash".to_owned(),
            invite_code: None,
            intent_id: "intent-1".to_owned(),
        };
        persistent
            .metadata_write()
            .put_kv(
                TABLE_PENDING_PLC_GENESES,
                "alice.test",
                &serde_json::to_vec(&pending).expect("encode pending"),
            )
            .expect("put pending");

        let view = TransactionView::new(
            persistent.metadata_read().as_ref(),
            persistent.block_reader(),
        );
        let intent = sample_intent("did:plc:alice", "alice.test");
        let decision = decide_account_creation(&view, &intent).expect("decision");
        let Outcome::Admit(events) = decision.outcome else {
            panic!("expected admit");
        };
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].cursor(), 1);
        assert_eq!(events[1].cursor(), 2);
        assert_eq!(decision.writes.event_seq_range(), Some(1..=2));
        assert!(decision.writes.ops().iter().any(|op| {
            matches!(
                op,
                MetadataBatchOp::Delete {
                    table,
                    key,
                } if *table == TABLE_PENDING_PLC_GENESES && key == "alice.test"
            )
        }));

        persistent
            .metadata_write()
            .put_account_with_handle("did:plc:alice", "alice.test", &intent.account_bytes)
            .expect("put existing account");
        let existing_did = decide_account_creation(&view, &intent).expect("existing did");
        assert!(existing_did.writes.is_empty());
        assert!(matches!(
            existing_did.outcome,
            Outcome::Refuse(Refusal::AccountExists { .. })
        ));

        let taken_handle_intent = sample_intent("did:plc:bob", "alice.test");
        persistent
            .metadata_write()
            .put_kv(TABLE_HANDLE_INDEX, "alice.test", b"did:plc:alice")
            .expect("put handle index");
        let taken_handle =
            decide_account_creation(&view, &taken_handle_intent).expect("taken handle");
        assert!(taken_handle.writes.is_empty());
        assert!(matches!(
            taken_handle.outcome,
            Outcome::Refuse(Refusal::HandleTaken { .. })
        ));
    }

    #[test]
    fn decide_account_creation_reuses_existing_intent_events_without_appending() {
        let persistent = PersistentStateStore::in_memory().expect("in memory store");
        persistent
            .metadata_write()
            .set_event_generation_identity("gen-1")
            .expect("gen id");

        let mut intent = sample_intent("did:plc:reuse", "reuse.test");
        for draft in &mut intent.event_drafts {
            draft.creation_intent_id = Some("intent-reuse-1".to_owned());
        }

        let view = TransactionView::new(
            persistent.metadata_read().as_ref(),
            persistent.block_reader(),
        );
        let first_decision = decide_account_creation(&view, &intent).expect("first decision");
        let Outcome::Admit(first_events) = &first_decision.outcome else {
            panic!("expected admit");
        };
        assert_eq!(first_events.len(), 2);
        assert_eq!(first_decision.writes.event_seq_range(), Some(1..=2));

        let only_event_ops: Vec<MetadataBatchOp> = first_decision
            .writes
            .ops()
            .iter()
            .filter(|op| {
                matches!(
                    op,
                    MetadataBatchOp::AppendEvent { .. }
                        | MetadataBatchOp::PutEventIdentityIndex { .. }
                )
            })
            .cloned()
            .collect();
        persistent
            .metadata_write()
            .apply_batch(&only_event_ops)
            .expect("seed existing intent events");

        let retry_decision = decide_account_creation(&view, &intent).expect("retry decision");
        let Outcome::Admit(retry_events) = &retry_decision.outcome else {
            panic!("expected admit on retry");
        };
        assert_eq!(retry_events.len(), 2);
        assert_eq!(retry_events[0].cursor(), 1);
        assert_eq!(retry_events[1].cursor(), 2);
        assert_eq!(retry_decision.writes.event_seq_range(), None);
        assert!(!retry_decision
            .writes
            .ops()
            .iter()
            .any(|op| matches!(op, MetadataBatchOp::AppendEvent { .. })));
    }
}
