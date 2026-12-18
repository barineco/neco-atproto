// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto_core::Did;
use necoherence::exact_json::JsonValue;

use crate::account::EmailTokenRecord;
use crate::persistent_state::{
    extract_session_did, validate_pending_plc_update, PendingPlcUpdate, PersistenceFailure,
};
use crate::storage_ports::{
    BlobMeta, MetadataBatchOp, TABLE_ACCOUNTS, TABLE_ACCOUNT_DELETION_TOKENS,
    TABLE_ACCOUNT_PREFERENCES, TABLE_BLOB_META, TABLE_DID_DOC_RECEIPTS, TABLE_PENDING_PLC_UPDATES,
    TABLE_PLC_OPERATION_TOKENS, TABLE_SESSIONS, TABLE_SIGNING_KEY_REFS,
};
use crate::write_transaction::failure::{Decision, Outcome};
use crate::write_transaction::plan::BatchPlan;
use crate::write_transaction::view::TransactionView;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthorityReceiptIntent {
    pub(crate) did: Did,
    pub(crate) key_identity: String,
    pub(crate) receipt_bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionPairIntent {
    pub(crate) first_hash: String,
    pub(crate) first_bytes: Vec<u8>,
    pub(crate) second_hash: String,
    pub(crate) second_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlcTokenConsumeRefusal {
    Invalid,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingPlcUpdateRefusal {
    AlreadyExists,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BlobRegistrationIntent {
    pub(crate) cid: String,
    pub(crate) mime: String,
    pub(crate) size: u64,
}

fn encode_json<T: serde::Serialize>(
    value: &T,
    op: &'static str,
    subject: &str,
) -> Result<Vec<u8>, PersistenceFailure> {
    serde_json::to_vec(value)
        .map_err(|err| PersistenceFailure::decode_with_source(op, subject, err))
}

pub(crate) fn decide_authority_receipt(
    _view: &TransactionView<'_>,
    intent: &AuthorityReceiptIntent,
) -> Result<Decision<(), ()>, PersistenceFailure> {
    let did = intent.did.as_str();
    Ok(Decision {
        writes: BatchPlan::new(vec![
            MetadataBatchOp::Put {
                table: TABLE_SIGNING_KEY_REFS,
                key: did.to_owned(),
                value: intent.key_identity.as_bytes().to_vec(),
            },
            MetadataBatchOp::Put {
                table: TABLE_DID_DOC_RECEIPTS,
                key: did.to_owned(),
                value: intent.receipt_bytes.clone(),
            },
        ]),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_session_creation(
    _view: &TransactionView<'_>,
    intent: &SessionPairIntent,
) -> Result<Decision<(), ()>, PersistenceFailure> {
    let mut ops = vec![
        MetadataBatchOp::Put {
            table: TABLE_SESSIONS,
            key: intent.first_hash.clone(),
            value: intent.first_bytes.clone(),
        },
        MetadataBatchOp::Put {
            table: TABLE_SESSIONS,
            key: intent.second_hash.clone(),
            value: intent.second_bytes.clone(),
        },
    ];
    if let Some(did) = extract_session_did(&intent.first_bytes) {
        ops.push(MetadataBatchOp::PutSessionIndex {
            did,
            token_hash: intent.first_hash.clone(),
        });
    }
    if let Some(did) = extract_session_did(&intent.second_bytes) {
        ops.push(MetadataBatchOp::PutSessionIndex {
            did,
            token_hash: intent.second_hash.clone(),
        });
    }
    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_session_deletion(
    view: &TransactionView<'_>,
    did: &str,
) -> Result<Decision<usize, ()>, PersistenceFailure> {
    let hashes = view.list_session_hashes_for_did(did)?;
    let count = hashes.len();
    let mut ops = Vec::with_capacity(count.saturating_mul(2));
    for token_hash in hashes {
        ops.push(MetadataBatchOp::Delete {
            table: TABLE_SESSIONS,
            key: token_hash.clone(),
        });
        ops.push(MetadataBatchOp::DeleteSessionIndex {
            did: did.to_owned(),
            token_hash,
        });
    }
    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(count),
    })
}

pub(crate) fn decide_account_deletion_token(
    _view: &TransactionView<'_>,
    did: &str,
    record: &EmailTokenRecord,
) -> Result<Decision<(), ()>, PersistenceFailure> {
    record.validate().map_err(|err| {
        PersistenceFailure::decode_with_source("validate account deletion token", did, err)
    })?;
    let encoded = encode_json(record, "encode account deletion token", did)?;
    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Put {
            table: TABLE_ACCOUNT_DELETION_TOKENS,
            key: did.to_owned(),
            value: encoded,
        }]),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_put_plc_token(
    _view: &TransactionView<'_>,
    record: &EmailTokenRecord,
) -> Result<Decision<(), ()>, PersistenceFailure> {
    record.validate().map_err(|err| {
        PersistenceFailure::decode_with_source("validate plc operation token", &record.did, err)
    })?;
    let encoded = encode_json(record, "encode plc operation token", &record.did)?;
    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Put {
            table: TABLE_PLC_OPERATION_TOKENS,
            key: record.did.clone(),
            value: encoded,
        }]),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_consume_plc_token(
    view: &TransactionView<'_>,
    did: &str,
    token_identity: &str,
    now: u64,
) -> Result<Decision<(), PlcTokenConsumeRefusal>, PersistenceFailure> {
    let Some(bytes) = view.get_kv(TABLE_PLC_OPERATION_TOKENS, did)? else {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(PlcTokenConsumeRefusal::Invalid),
        });
    };
    let mut record: EmailTokenRecord = serde_json::from_slice(&bytes).map_err(|err| {
        PersistenceFailure::decode_with_source("decode plc operation token", did, err)
    })?;
    if record.consumed || record.token_identity != token_identity {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(PlcTokenConsumeRefusal::Invalid),
        });
    }
    if now >= record.expires_at {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(PlcTokenConsumeRefusal::Expired),
        });
    }
    record.consumed = true;
    record.validate().map_err(|err| {
        PersistenceFailure::decode_with_source("validate plc operation token", did, err)
    })?;
    let encoded = encode_json(&record, "encode plc operation token", did)?;
    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Put {
            table: TABLE_PLC_OPERATION_TOKENS,
            key: did.to_owned(),
            value: encoded,
        }]),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_put_pending_plc_update(
    view: &TransactionView<'_>,
    pending: &PendingPlcUpdate,
) -> Result<Decision<(), PendingPlcUpdateRefusal>, PersistenceFailure> {
    let account_exists = view.get_kv(TABLE_ACCOUNTS, &pending.did)?.is_some();
    validate_pending_plc_update(&pending.did, pending, account_exists)?;
    if view
        .get_kv(TABLE_PENDING_PLC_UPDATES, &pending.did)?
        .is_some()
    {
        return Ok(Decision {
            writes: BatchPlan::empty(),
            outcome: Outcome::Refuse(PendingPlcUpdateRefusal::AlreadyExists),
        });
    }
    let encoded = encode_json(pending, "encode pending plc update", &pending.did)?;
    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Put {
            table: TABLE_PENDING_PLC_UPDATES,
            key: pending.did.clone(),
            value: encoded,
        }]),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_delete_pending_plc_update(
    _view: &TransactionView<'_>,
    did: &str,
) -> Result<Decision<(), ()>, PersistenceFailure> {
    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Delete {
            table: TABLE_PENDING_PLC_UPDATES,
            key: did.to_owned(),
        }]),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_put_preferences(
    view: &TransactionView<'_>,
    did: &str,
    incoming_app_bsky: &[JsonValue],
) -> Result<Decision<(), ()>, PersistenceFailure> {
    let mut next = crate::preferences::load_from_view(view, did)?;
    next.retain(|value| !crate::preferences::in_namespace(value));
    next.extend(
        incoming_app_bsky
            .iter()
            .filter(|value| !crate::preferences::is_declared_age_pref(value))
            .cloned(),
    );
    let bytes = crate::contracts::encode_exact_json_bytes(&JsonValue::Obj(vec![(
        "preferences".into(),
        JsonValue::Arr(next),
    )]))
    .map_err(|err| PersistenceFailure::decode_with_source("encode preferences", did, err))?;
    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Put {
            table: TABLE_ACCOUNT_PREFERENCES,
            key: did.to_owned(),
            value: bytes,
        }]),
        outcome: Outcome::Admit(()),
    })
}

pub(crate) fn decide_blob_registration(
    _view: &TransactionView<'_>,
    intent: &BlobRegistrationIntent,
) -> Result<Decision<(), ()>, PersistenceFailure> {
    let meta = BlobMeta {
        cid: intent.cid.clone(),
        mime: intent.mime.clone(),
        size: intent.size,
    };
    let encoded = encode_json(&meta, "encode blob meta", &intent.cid)?;
    Ok(Decision {
        writes: BatchPlan::new(vec![MetadataBatchOp::Put {
            table: TABLE_BLOB_META,
            key: intent.cid.clone(),
            value: encoded,
        }]),
        outcome: Outcome::Admit(()),
    })
}
