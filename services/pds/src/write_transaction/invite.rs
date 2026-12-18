// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::collections::BTreeSet;

use crate::admin::{admit_in_view, append_consumed_invite_use, InviteAdmission, InviteCodeRecord};
use crate::persistent_state::PersistenceFailure;
use crate::storage_ports::{MetadataBatchOp, TABLE_INVITE_CODES};
use crate::write_transaction::failure::{Decision, Operation, Outcome, Refusal};
use crate::write_transaction::plan::BatchPlan;
use crate::write_transaction::view::TransactionView;
use neco_atproto_server_core::context::InviteCodeRejection;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InviteConsumptionIntent {
    pub(crate) operation: Operation,
    pub(crate) invite_code_required: bool,
    pub(crate) invite_code: Option<String>,
    pub(crate) used_by: String,
    pub(crate) used_at: String,
    pub(crate) code_source: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InviteCreationIntent {
    pub(crate) candidates: Vec<String>,
    pub(crate) use_count: u32,
    pub(crate) for_account: Option<String>,
    pub(crate) created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InviteDisableIntent {
    pub(crate) codes: Vec<String>,
    pub(crate) accounts: Vec<String>,
}

fn refuse_invite(
    operation: Operation,
    rejection: InviteCodeRejection,
    source: &'static str,
) -> Decision<(), Refusal> {
    Decision {
        writes: BatchPlan::empty(),
        outcome: Outcome::Refuse(Refusal::InviteRefused {
            operation,
            rejection,
            source,
        }),
    }
}

pub(crate) fn decide_invite_consumption(
    view: &TransactionView<'_>,
    intent: &InviteConsumptionIntent,
) -> Result<Decision<(), Refusal>, PersistenceFailure> {
    let admission =
        InviteAdmission::from_settings(intent.invite_code_required, intent.invite_code.as_deref());
    let record = match admit_in_view(view, &intent.used_by, &admission)? {
        Ok(Some(record)) => record,
        Ok(None) => {
            return Ok(Decision {
                writes: BatchPlan::empty(),
                outcome: Outcome::Admit(()),
            });
        }
        Err(rejection) => {
            crate::core::pause_at(crate::core::PausePoint::InviteDecided);
            return Ok(refuse_invite(
                intent.operation,
                rejection,
                intent.code_source,
            ));
        }
    };
    crate::core::pause_at(crate::core::PausePoint::InviteRead);
    let op = append_consumed_invite_use(&record, &intent.used_by, &intent.used_at)?;
    crate::core::pause_at(crate::core::PausePoint::InviteDecided);
    Ok(Decision {
        writes: BatchPlan::new(vec![op]),
        outcome: Outcome::Admit(()),
    })
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn decide_reserved_invite_consumption(
    view: &TransactionView<'_>,
    code: &str,
    used_by: &str,
) -> Result<MetadataBatchOp, PersistenceFailure> {
    let bytes = view.get_kv(TABLE_INVITE_CODES, code)?.ok_or_else(|| {
        PersistenceFailure::decode("consume reserved invite", code, "reserved invite is absent")
    })?;
    let record: InviteCodeRecord = serde_json::from_slice(&bytes).map_err(|err| {
        PersistenceFailure::decode_with_source("decode reserved invite", code, err)
    })?;
    crate::admin::consume_invite_code(&record, used_by)
}

pub(crate) fn decide_invite_creation(
    view: &TransactionView<'_>,
    intent: &InviteCreationIntent,
) -> Result<Decision<String, Refusal>, PersistenceFailure> {
    for candidate in &intent.candidates {
        if view.get_kv(TABLE_INVITE_CODES, candidate)?.is_none() {
            let record = InviteCodeRecord {
                code: candidate.clone(),
                available: intent.use_count,
                disabled: false,
                for_account: intent.for_account.clone(),
                uses: Vec::new(),
                created_at: intent.created_at.clone(),
            };
            let encoded = serde_json::to_vec(&record).map_err(|err| {
                PersistenceFailure::decode_with_source("encode invite code", candidate, err)
            })?;
            return Ok(Decision {
                writes: BatchPlan::new(vec![MetadataBatchOp::Put {
                    table: TABLE_INVITE_CODES,
                    key: candidate.clone(),
                    value: encoded,
                }]),
                outcome: Outcome::Admit(candidate.clone()),
            });
        }
    }
    Err(PersistenceFailure::decode(
        "create invite code",
        "invite_codes",
        "invite code generation collided",
    ))
}

pub(crate) fn decide_invite_disable(
    view: &TransactionView<'_>,
    intent: &InviteDisableIntent,
) -> Result<Decision<u64, Refusal>, PersistenceFailure> {
    let target_codes: BTreeSet<&str> = intent.codes.iter().map(String::as_str).collect();
    let target_accounts: BTreeSet<&str> = intent.accounts.iter().map(String::as_str).collect();
    let entries = view.list_kv(TABLE_INVITE_CODES)?;
    let mut ops = Vec::new();
    let mut disabled_count = 0u64;
    for (key, bytes) in entries {
        let mut record: InviteCodeRecord = serde_json::from_slice(&bytes).map_err(|err| {
            PersistenceFailure::decode_with_source("decode invite code", &key, err)
        })?;
        let matches_code = target_codes.contains(record.code.as_str());
        let matches_account = record
            .for_account
            .as_deref()
            .is_some_and(|did| target_accounts.contains(did));
        if (matches_code || matches_account) && !record.disabled {
            record.disabled = true;
            let encoded = serde_json::to_vec(&record).map_err(|err| {
                PersistenceFailure::decode_with_source("encode invite code", &record.code, err)
            })?;
            ops.push(MetadataBatchOp::Put {
                table: TABLE_INVITE_CODES,
                key: record.code,
                value: encoded,
            });
            disabled_count += 1;
        }
    }
    Ok(Decision {
        writes: BatchPlan::new(ops),
        outcome: Outcome::Admit(disabled_count),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::InviteUseState;
    use crate::persistent_state::PersistentStateStore;

    #[test]
    fn decide_invite_consumption_covers_all_four_refusal_reasons_and_admission() {
        let persistent = PersistentStateStore::in_memory().expect("in memory store");
        let view = TransactionView::new(
            persistent.metadata_read().as_ref(),
            persistent.block_reader(),
        );

        let missing = decide_invite_consumption(
            &view,
            &InviteConsumptionIntent {
                operation: Operation::AccountCreation,
                invite_code_required: true,
                invite_code: Some(String::new()),
                used_by: "did:plc:alice".to_owned(),
                used_at: "2026-10-15T10:00:00Z".to_owned(),
                code_source: "test.inviteCode",
            },
        )
        .expect("missing decision");
        assert!(missing.writes.is_empty());
        assert!(matches!(
            missing.outcome,
            Outcome::Refuse(Refusal::InviteRefused {
                rejection: InviteCodeRejection::Missing { .. },
                ..
            })
        ));

        let not_found = decide_invite_consumption(
            &view,
            &InviteConsumptionIntent {
                operation: Operation::AccountCreation,
                invite_code_required: true,
                invite_code: Some("pds-missing".to_owned()),
                used_by: "did:plc:alice".to_owned(),
                used_at: "2026-10-15T10:00:00Z".to_owned(),
                code_source: "test.inviteCode",
            },
        )
        .expect("not found decision");
        assert!(not_found.writes.is_empty());
        assert!(matches!(
            not_found.outcome,
            Outcome::Refuse(Refusal::InviteRefused {
                rejection: InviteCodeRejection::NotFound { .. },
                ..
            })
        ));

        let disabled_record = InviteCodeRecord {
            code: "pds-disabled".to_owned(),
            available: 1,
            disabled: true,
            for_account: None,
            uses: Vec::new(),
            created_at: "2026-10-15T09:00:00Z".to_owned(),
        };
        let exhausted_record = InviteCodeRecord {
            code: "pds-exhausted".to_owned(),
            available: 0,
            disabled: false,
            for_account: None,
            uses: Vec::new(),
            created_at: "2026-10-15T09:00:00Z".to_owned(),
        };
        let active_record = InviteCodeRecord {
            code: "pds-active".to_owned(),
            available: 2,
            disabled: false,
            for_account: None,
            uses: Vec::new(),
            created_at: "2026-10-15T09:00:00Z".to_owned(),
        };
        for record in [&disabled_record, &exhausted_record, &active_record] {
            let encoded = serde_json::to_vec(record).expect("encode record");
            persistent
                .metadata_write()
                .put_kv(TABLE_INVITE_CODES, &record.code, &encoded)
                .expect("put invite");
        }

        let disabled = decide_invite_consumption(
            &view,
            &InviteConsumptionIntent {
                operation: Operation::AccountCreation,
                invite_code_required: true,
                invite_code: Some("pds-disabled".to_owned()),
                used_by: "did:plc:alice".to_owned(),
                used_at: "2026-10-15T10:00:00Z".to_owned(),
                code_source: "test.inviteCode",
            },
        )
        .expect("disabled decision");
        assert!(disabled.writes.is_empty());
        assert!(matches!(
            disabled.outcome,
            Outcome::Refuse(Refusal::InviteRefused {
                rejection: InviteCodeRejection::Disabled { .. },
                ..
            })
        ));

        let exhausted = decide_invite_consumption(
            &view,
            &InviteConsumptionIntent {
                operation: Operation::AccountCreation,
                invite_code_required: true,
                invite_code: Some("pds-exhausted".to_owned()),
                used_by: "did:plc:alice".to_owned(),
                used_at: "2026-10-15T10:00:00Z".to_owned(),
                code_source: "test.inviteCode",
            },
        )
        .expect("exhausted decision");
        assert!(exhausted.writes.is_empty());
        assert!(matches!(
            exhausted.outcome,
            Outcome::Refuse(Refusal::InviteRefused {
                rejection: InviteCodeRejection::Exhausted { .. },
                ..
            })
        ));

        let admitted = decide_invite_consumption(
            &view,
            &InviteConsumptionIntent {
                operation: Operation::AccountCreation,
                invite_code_required: true,
                invite_code: Some("pds-active".to_owned()),
                used_by: "did:plc:alice".to_owned(),
                used_at: "2026-10-15T10:00:00Z".to_owned(),
                code_source: "test.inviteCode",
            },
        )
        .expect("admitted decision");
        assert_eq!(admitted.outcome, Outcome::Admit(()));
        assert_eq!(admitted.writes.ops().len(), 1);
        let MetadataBatchOp::Put { table, key, value } = &admitted.writes.ops()[0] else {
            panic!("expected Put batch op");
        };
        assert_eq!(*table, TABLE_INVITE_CODES);
        assert_eq!(key, "pds-active");
        let updated: InviteCodeRecord = serde_json::from_slice(value).expect("decode updated");
        assert_eq!(updated.available, 1);
        assert_eq!(updated.uses.len(), 1);
        assert_eq!(updated.uses[0].used_by, "did:plc:alice");
        assert_eq!(updated.uses[0].state, InviteUseState::Consumed);
    }

    #[test]
    fn decide_invite_creation_picks_first_free_candidate_and_fails_when_all_collide() {
        let persistent = PersistentStateStore::in_memory().expect("in memory store");
        let existing = InviteCodeRecord {
            code: "c1".to_owned(),
            available: 1,
            disabled: false,
            for_account: None,
            uses: Vec::new(),
            created_at: "2026-10-15T09:00:00Z".to_owned(),
        };
        persistent
            .metadata_write()
            .put_kv(
                TABLE_INVITE_CODES,
                "c1",
                &serde_json::to_vec(&existing).expect("encode"),
            )
            .expect("put c1");

        let view = TransactionView::new(
            persistent.metadata_read().as_ref(),
            persistent.block_reader(),
        );
        let decision = decide_invite_creation(
            &view,
            &InviteCreationIntent {
                candidates: vec!["c1".to_owned(), "c2".to_owned()],
                use_count: 3,
                for_account: None,
                created_at: "2026-10-15T10:00:00Z".to_owned(),
            },
        )
        .expect("creation decision");
        assert_eq!(decision.outcome, Outcome::Admit("c2".to_owned()));
        assert_eq!(decision.writes.ops().len(), 1);

        let err = decide_invite_creation(
            &view,
            &InviteCreationIntent {
                candidates: vec!["c1".to_owned()],
                use_count: 1,
                for_account: None,
                created_at: "2026-10-15T10:00:00Z".to_owned(),
            },
        )
        .expect_err("all collided candidates must fail");
        assert!(err.to_string().contains("invite code generation collided"));
    }

    #[test]
    fn decide_invite_disable_matches_codes_and_accounts_idempotently() {
        let persistent = PersistentStateStore::in_memory().expect("in memory store");
        for (code, disabled, for_account) in [
            ("code-1", false, None),
            ("code-2", true, Some("did:plc:alice")),
            ("code-3", false, Some("did:plc:alice")),
            ("code-4", false, Some("did:plc:bob")),
        ] {
            let record = InviteCodeRecord {
                code: code.to_owned(),
                available: 1,
                disabled,
                for_account: for_account.map(str::to_owned),
                uses: Vec::new(),
                created_at: "2026-10-15T09:00:00Z".to_owned(),
            };
            persistent
                .metadata_write()
                .put_kv(
                    TABLE_INVITE_CODES,
                    code,
                    &serde_json::to_vec(&record).expect("encode"),
                )
                .expect("put invite");
        }
        let view = TransactionView::new(
            persistent.metadata_read().as_ref(),
            persistent.block_reader(),
        );
        let decision = decide_invite_disable(
            &view,
            &InviteDisableIntent {
                codes: vec!["code-1".to_owned()],
                accounts: vec!["did:plc:alice".to_owned()],
            },
        )
        .expect("disable decision");
        assert_eq!(decision.outcome, Outcome::Admit(2));
        assert_eq!(decision.writes.ops().len(), 2);
    }
}
