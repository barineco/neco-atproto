// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto_core::{Did, Handle};

use crate::admin::{
    admit_in_view, release_invite_code, reserve_invite_code, InviteAdmission, InviteCodeRecord,
};
use crate::persistent_state::{
    extract_account_handle, validate_pending_plc_genesis, PendingPlcGenesis, PersistenceFailure,
    PlcGenesisRejection, PlcGenesisStage,
};
use crate::storage_ports::{
    MetadataBatchOp, TABLE_ACCOUNTS, TABLE_INVITE_CODES, TABLE_PENDING_PLC_GENESES,
    TABLE_PLC_GENESIS_REJECTIONS,
};
use crate::write_transaction::failure::{Decision, Operation, Outcome, Provenanced, Refusal};
use crate::write_transaction::plan::BatchPlan;
use crate::write_transaction::view::TransactionView;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdvancePendingPlcGenesisIntent {
    pub(crate) handle: String,
    pub(crate) stage: PlcGenesisStage,
    pub(crate) bound_key_identity: Option<String>,
}

#[cfg(test)]
pub(crate) fn decide_put_pending_plc_genesis(
    view: &TransactionView<'_>,
    intent: &PendingPlcGenesis,
) -> Result<Decision<(), Refusal>, PersistenceFailure> {
    let account_exists = view.get_kv(TABLE_ACCOUNTS, &intent.did)?.is_some();
    validate_pending_plc_genesis(&intent.handle, intent, account_exists)?;
    let encoded = serde_json::to_vec(intent).map_err(|err| {
        PersistenceFailure::decode_with_source("encode pending plc genesis", &intent.handle, err)
    })?;
    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Put {
            table: TABLE_PENDING_PLC_GENESES,
            key: intent.handle.clone(),
            value: encoded,
        }]),
        outcome: Outcome::Admit(()),
    })
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn decide_prepare_plc_genesis(
    view: &TransactionView<'_>,
    intent: &PendingPlcGenesis,
    admission: &InviteAdmission,
    reserved_at: &str,
) -> Result<Decision<Option<PendingPlcGenesis>, Refusal>, PersistenceFailure> {
    if let Some(existing_bytes) = view.get_kv(TABLE_PENDING_PLC_GENESES, &intent.handle)? {
        let existing: PendingPlcGenesis =
            serde_json::from_slice(&existing_bytes).map_err(|err| {
                PersistenceFailure::decode_with_source(
                    "decode existing pending plc genesis",
                    &intent.handle,
                    err,
                )
            })?;
        let account_exists = view.get_kv(TABLE_ACCOUNTS, &existing.did)?.is_some();
        validate_pending_plc_genesis(&existing.handle, &existing, account_exists)?;
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Admit(Some(existing)),
        });
    }

    let handle = Handle::new(&intent.handle).map_err(|err| {
        PersistenceFailure::decode_with_source("prepare pending plc genesis", &intent.handle, err)
    })?;
    let did = Did::new(&intent.did).map_err(|err| {
        PersistenceFailure::decode_with_source("prepare pending plc genesis", &intent.did, err)
    })?;

    if let Some(existing_did) = view.resolve_handle(handle.as_str())? {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(Refusal::HandleTaken {
                operation: Operation::PlcGenesis,
                handle: Provenanced::new(handle, "prepare_plc_genesis.handle"),
                existing_did,
            }),
        });
    }

    if let Some(existing_bytes) = view.get_kv(TABLE_ACCOUNTS, did.as_str())? {
        let existing_handle = extract_account_handle(&existing_bytes)?;
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(Refusal::AccountExists {
                operation: Operation::PlcGenesis,
                did: Provenanced::new(did, "prepare_plc_genesis.did"),
                existing_handle,
            }),
        });
    }

    let admitted = match admit_in_view(view, did.as_str(), admission)? {
        Ok(record) => record,
        Err(rejection) => {
            crate::core::pause_at(crate::core::PausePoint::InviteDecided);
            return Ok(Decision {
                writes: BatchPlan::empty(),
                outcome: Outcome::Refuse(Refusal::InviteRefused {
                    operation: Operation::PlcGenesis,
                    rejection,
                    source: "prepare_plc_genesis.inviteCode",
                }),
            });
        }
    };

    let mut prepared_intent = intent.clone();
    let mut ops = Vec::with_capacity(2);
    if let Some(record) = admitted {
        crate::core::pause_at(crate::core::PausePoint::InviteRead);
        ops.push(reserve_invite_code(&record, did.as_str(), reserved_at)?);
        prepared_intent.invite_code = Some(record.code);
    } else {
        prepared_intent.invite_code = None;
    }
    crate::core::pause_at(crate::core::PausePoint::InviteDecided);

    validate_pending_plc_genesis(&prepared_intent.handle, &prepared_intent, false)?;
    let encoded = serde_json::to_vec(&prepared_intent).map_err(|err| {
        PersistenceFailure::decode_with_source(
            "encode pending plc genesis",
            &prepared_intent.handle,
            err,
        )
    })?;
    ops.push(MetadataBatchOp::Put {
        table: TABLE_PENDING_PLC_GENESES,
        key: prepared_intent.handle.clone(),
        value: encoded,
    });
    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(None),
    })
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
fn release_pending_ops(
    view: &TransactionView<'_>,
    handle: &str,
) -> Result<Option<(PendingPlcGenesis, Vec<MetadataBatchOp>)>, PersistenceFailure> {
    let Some(bytes) = view.get_kv(TABLE_PENDING_PLC_GENESES, handle)? else {
        return Ok(None);
    };
    let pending: PendingPlcGenesis = serde_json::from_slice(&bytes).map_err(|err| {
        PersistenceFailure::decode_with_source("decode pending plc genesis", handle, err)
    })?;
    let mut ops = Vec::with_capacity(3);
    ops.push(MetadataBatchOp::Delete {
        table: TABLE_PENDING_PLC_GENESES,
        key: pending.handle.clone(),
    });
    if let Some(code) = pending.invite_code.as_deref() {
        let invite_bytes = view.get_kv(TABLE_INVITE_CODES, code)?.ok_or_else(|| {
            PersistenceFailure::decode(
                "release reserved invite",
                code,
                "reserved invite record is absent",
            )
        })?;
        let record: InviteCodeRecord = serde_json::from_slice(&invite_bytes).map_err(|err| {
            PersistenceFailure::decode_with_source("decode reserved invite", code, err)
        })?;
        ops.push(release_invite_code(&record, &pending.did)?);
    }
    Ok(Some((pending, ops)))
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn decide_release_pending_plc_genesis(
    view: &TransactionView<'_>,
    handle: &str,
) -> Result<Decision<(), Refusal>, PersistenceFailure> {
    let Some((_, ops)) = release_pending_ops(view, handle)? else {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Admit(()),
        });
    };
    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(()),
    })
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn decide_release_rejected_plc_genesis(
    view: &TransactionView<'_>,
    handle: &str,
    directory_status: u16,
    observed_at: &str,
) -> Result<Decision<(), Refusal>, PersistenceFailure> {
    let Some((pending, mut ops)) = release_pending_ops(view, handle)? else {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Admit(()),
        });
    };
    let rejection = PlcGenesisRejection {
        did: pending.did.clone(),
        handle: pending.handle.clone(),
        directory_status,
        observed_at: observed_at.to_owned(),
    };
    let encoded_rejection = serde_json::to_vec(&rejection).map_err(|err| {
        PersistenceFailure::decode_with_source("encode plc genesis rejection", &pending.did, err)
    })?;
    ops.push(MetadataBatchOp::Put {
        table: TABLE_PLC_GENESIS_REJECTIONS,
        key: pending.did,
        value: encoded_rejection,
    });
    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_advance_pending_plc_genesis(
    view: &TransactionView<'_>,
    intent: &AdvancePendingPlcGenesisIntent,
) -> Result<Decision<(), Refusal>, PersistenceFailure> {
    let Some(bytes) = view.get_kv(TABLE_PENDING_PLC_GENESES, &intent.handle)? else {
        return Err(PersistenceFailure::decode(
            "advance pending plc genesis",
            &intent.handle,
            "pending PLC genesis is absent",
        ));
    };
    let mut current: PendingPlcGenesis = serde_json::from_slice(&bytes).map_err(|err| {
        PersistenceFailure::decode_with_source("decode pending plc genesis", &intent.handle, err)
    })?;
    let allowed = matches!(
        (&current.stage, &intent.stage),
        (PlcGenesisStage::Prepared, PlcGenesisStage::Prepared)
            | (PlcGenesisStage::Prepared, PlcGenesisStage::Submitted)
            | (PlcGenesisStage::Submitted, PlcGenesisStage::Submitted)
            | (PlcGenesisStage::Submitted, PlcGenesisStage::Observed)
            | (PlcGenesisStage::Observed, PlcGenesisStage::Observed)
            | (PlcGenesisStage::Observed, PlcGenesisStage::KeyBound)
            | (PlcGenesisStage::KeyBound, PlcGenesisStage::KeyBound)
    );
    if !allowed
        || (intent.stage == PlcGenesisStage::KeyBound) != intent.bound_key_identity.is_some()
    {
        return Err(PersistenceFailure::decode(
            "advance pending plc genesis",
            &intent.handle,
            "pending PLC genesis transition is invalid",
        ));
    }
    current.stage = intent.stage.clone();
    current.bound_key_identity = intent.bound_key_identity.clone();
    let account_exists = view.get_kv(TABLE_ACCOUNTS, &current.did)?.is_some();
    validate_pending_plc_genesis(&current.handle, &current, account_exists)?;
    let encoded = serde_json::to_vec(&current).map_err(|err| {
        PersistenceFailure::decode_with_source("encode pending plc genesis", &current.handle, err)
    })?;
    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Put {
            table: TABLE_PENDING_PLC_GENESES,
            key: current.handle,
            value: encoded,
        }]),
        outcome: Outcome::Admit(()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistent_state::PersistentStateStore;
    use neco_atproto_core::Handle;
    use neco_atproto_identity::plc::PlcOperationBuilder;

    fn sample_genesis(handle: &str) -> PendingPlcGenesis {
        let rotation = crate::api::PdsSigningKey::from_bytes([0x31; 32]).expect("rotation key");
        let repository = crate::api::PdsSigningKey::from_bytes([0x32; 32]).expect("repository key");
        let repository_did_key = repository.did_key().to_owned();
        let op = PlcOperationBuilder::new()
            .rotation_key(rotation.did_key())
            .verification_method("atproto", &repository_did_key)
            .handle(&Handle::new(handle).expect("handle"))
            .pds_endpoint("https://pds.test")
            .build_genesis()
            .expect("unsigned")
            .sign_genesis(&rotation)
            .expect("signed");
        let intent_id =
            crate::persistent_state::compute_plc_genesis_intent_id(&op).expect("intent id");
        PendingPlcGenesis {
            did: op.genesis_did().expect("did").as_str().to_owned(),
            handle: handle.to_owned(),
            pds_endpoint: "https://pds.test".to_owned(),
            rotation_did_key: rotation.did_key().to_owned(),
            preparation_identity: "prep-1".to_owned(),
            repository_did_key,
            signature: match op.raw() {
                necoherence::exact_json::JsonValue::Obj(members) => members
                    .iter()
                    .find(|(key, _)| key == "sig")
                    .and_then(|(_, value)| match value {
                        necoherence::exact_json::JsonValue::Str(text) => Some(text.as_str()),
                        _ => None,
                    })
                    .expect("sig")
                    .to_owned(),
                _ => panic!("expected object"),
            },
            stage: PlcGenesisStage::Prepared,
            bound_key_identity: None,
            email: None,
            password_hash: "hash".to_owned(),
            invite_code: None,
            intent_id,
        }
    }

    #[test]
    fn decide_put_and_advance_pending_plc_genesis_enforce_stage_rules() {
        let persistent = PersistentStateStore::in_memory().expect("in memory store");
        let intent = sample_genesis("alice.test");
        let view = TransactionView::new(
            persistent.metadata_read().as_ref(),
            persistent.block_reader(),
        );
        let put_decision = decide_put_pending_plc_genesis(&view, &intent).expect("put decision");
        assert_eq!(put_decision.outcome, Outcome::Admit(()));
        persistent
            .metadata_write()
            .apply_batch(put_decision.writes.ops())
            .expect("apply put");

        let sub_decision = decide_advance_pending_plc_genesis(
            &view,
            &AdvancePendingPlcGenesisIntent {
                handle: "alice.test".to_owned(),
                stage: PlcGenesisStage::Submitted,
                bound_key_identity: None,
            },
        )
        .expect("submitted decision");
        persistent
            .metadata_write()
            .apply_batch(sub_decision.writes.ops())
            .expect("apply submitted");

        assert!(decide_advance_pending_plc_genesis(
            &view,
            &AdvancePendingPlcGenesisIntent {
                handle: "alice.test".to_owned(),
                stage: PlcGenesisStage::Prepared,
                bound_key_identity: None,
            },
        )
        .is_err());

        persistent
            .metadata_write()
            .put_account_with_handle("did:plc:other", "other.test", b"{}")
            .expect("put other");
        let mut conflicting = intent.clone();
        conflicting.did = "did:plc:other".to_owned();
        assert!(decide_put_pending_plc_genesis(&view, &conflicting).is_err());
    }
}
