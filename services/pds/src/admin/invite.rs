// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto_core::Did;
use neco_atproto_server_core::context::{InviteCodeRejection, ServerFailure};
use serde::{Deserialize, Serialize};

use crate::persistent_state::PersistenceFailure;
use crate::storage_ports::{MetadataBatchOp, TABLE_INVITE_CODES};
use crate::store_adapter::PdsStoreAdapter;
use crate::write_transaction::{
    decide_invite_creation, decide_invite_disable, BatchPlan, Decision, InviteCode,
    InviteCreationIntent, InviteDisableIntent, InviteTarget, Operation, Outcome, Refusal,
    TransactionFailure, TransactionTarget, TransactionView,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum InviteUseState {
    Reserved,
    Consumed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InviteUse {
    pub(crate) used_by: String,
    pub(crate) used_at: String,
    pub(crate) state: InviteUseState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InviteCodeRecord {
    pub(crate) code: String,
    pub(crate) available: u32,
    pub(crate) disabled: bool,
    pub(crate) for_account: Option<String>,
    pub(crate) uses: Vec<InviteUse>,
    pub(crate) created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InviteAdmission {
    Open,
    Required { presented: Option<String> },
}

impl InviteAdmission {
    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub(crate) fn from_settings(required: bool, presented: Option<&str>) -> Self {
        if required {
            Self::Required {
                presented: presented.map(str::to_owned),
            }
        } else {
            Self::Open
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct InviteStats {
    pub(crate) total: u64,
    pub(crate) active: u64,
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn admit_invite_code_checked<E>(
    did: &str,
    admission: &InviteAdmission,
    lookup: impl FnOnce(&str) -> Result<Option<InviteCodeRecord>, E>,
) -> Result<Result<Option<InviteCodeRecord>, InviteCodeRejection>, E> {
    let presented = match admission {
        InviteAdmission::Open => return Ok(Ok(None)),
        InviteAdmission::Required { presented } => presented,
    };
    let Some(code) = presented.as_deref().filter(|value| !value.is_empty()) else {
        return Ok(Err(InviteCodeRejection::Missing {
            did: did.to_owned(),
        }));
    };
    let Some(record) = lookup(code)? else {
        return Ok(Err(InviteCodeRejection::NotFound {
            code: code.to_owned(),
        }));
    };
    if record.disabled {
        return Ok(Err(InviteCodeRejection::Disabled {
            code: code.to_owned(),
        }));
    }
    if record.available == 0 {
        return Ok(Err(InviteCodeRejection::Exhausted {
            code: code.to_owned(),
        }));
    }
    Ok(Ok(Some(record)))
}

#[allow(dead_code)]
#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn admit_invite_code(
    did: &str,
    admission: &InviteAdmission,
    lookup: impl FnOnce(&str) -> Option<InviteCodeRecord>,
) -> Result<Option<InviteCodeRecord>, InviteCodeRejection> {
    match admit_invite_code_checked(did, admission, |code| {
        Ok::<_, std::convert::Infallible>(lookup(code))
    }) {
        Ok(result) => result,
        Err(never) => match never {},
    }
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn admit_in_view(
    view: &TransactionView<'_>,
    did: &str,
    admission: &InviteAdmission,
) -> Result<Result<Option<InviteCodeRecord>, InviteCodeRejection>, PersistenceFailure> {
    admit_invite_code_checked(did, admission, |code| {
        let Some(bytes) = view.get_kv(TABLE_INVITE_CODES, code)? else {
            return Ok(None);
        };
        let record: InviteCodeRecord = serde_json::from_slice(&bytes).map_err(|err| {
            PersistenceFailure::decode_with_source("decode invite code", code, err)
        })?;
        Ok(Some(record))
    })
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn reserve_invite_code(
    record: &InviteCodeRecord,
    did: &str,
    reserved_at: &str,
) -> Result<MetadataBatchOp, PersistenceFailure> {
    if record.disabled || record.available == 0 {
        return Err(PersistenceFailure::decode(
            "reserve invite code",
            &record.code,
            "invite code cannot be reserved",
        ));
    }
    if record
        .uses
        .iter()
        .any(|entry| entry.used_by == did && entry.state == InviteUseState::Reserved)
    {
        return Err(PersistenceFailure::decode(
            "reserve invite code",
            &record.code,
            "invite code is already reserved for this DID",
        ));
    }
    let mut updated = record.clone();
    updated.available -= 1;
    updated.uses.push(InviteUse {
        used_by: did.to_owned(),
        used_at: reserved_at.to_owned(),
        state: InviteUseState::Reserved,
    });
    encode_invite_put(&updated)
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn release_invite_code(
    record: &InviteCodeRecord,
    did: &str,
) -> Result<MetadataBatchOp, PersistenceFailure> {
    let Some(pos) = record
        .uses
        .iter()
        .rposition(|entry| entry.used_by == did && entry.state == InviteUseState::Reserved)
    else {
        return Err(PersistenceFailure::decode(
            "release invite code",
            &record.code,
            "reserved invite use for DID is absent",
        ));
    };
    let mut updated = record.clone();
    updated.uses.remove(pos);
    updated.available = updated.available.checked_add(1).ok_or_else(|| {
        PersistenceFailure::decode(
            "release invite code",
            &record.code,
            "available count overflow",
        )
    })?;
    encode_invite_put(&updated)
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn consume_invite_code(
    record: &InviteCodeRecord,
    did: &str,
) -> Result<MetadataBatchOp, PersistenceFailure> {
    let mut updated = record.clone();
    let Some(entry) = updated
        .uses
        .iter_mut()
        .find(|entry| entry.used_by == did && entry.state == InviteUseState::Reserved)
    else {
        return Err(PersistenceFailure::decode(
            "consume invite code",
            &record.code,
            "reserved invite use for DID is absent",
        ));
    };
    entry.state = InviteUseState::Consumed;
    encode_invite_put(&updated)
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn append_consumed_invite_use(
    record: &InviteCodeRecord,
    did: &str,
    used_at: &str,
) -> Result<MetadataBatchOp, PersistenceFailure> {
    if record.disabled || record.available == 0 {
        return Err(PersistenceFailure::decode(
            "append consumed invite use",
            &record.code,
            "invite code cannot be consumed",
        ));
    }
    let mut updated = record.clone();
    updated.available -= 1;
    updated.uses.push(InviteUse {
        used_by: did.to_owned(),
        used_at: used_at.to_owned(),
        state: InviteUseState::Consumed,
    });
    encode_invite_put(&updated)
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
fn encode_invite_put(record: &InviteCodeRecord) -> Result<MetadataBatchOp, PersistenceFailure> {
    let encoded = serde_json::to_vec(record).map_err(|err| {
        PersistenceFailure::decode_with_source("encode invite code", &record.code, err)
    })?;
    Ok(MetadataBatchOp::Put {
        table: TABLE_INVITE_CODES,
        key: record.code.clone(),
        value: encoded,
    })
}

pub(crate) struct InviteLedger<'a> {
    store: &'a PdsStoreAdapter,
}

#[allow(dead_code)]
impl<'a> InviteLedger<'a> {
    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub(crate) fn new(store: &'a PdsStoreAdapter) -> Self {
        Self { store }
    }

    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub(crate) fn issue(
        &self,
        candidates: Vec<String>,
        use_count: u32,
        for_account: Option<String>,
        created_at: String,
    ) -> Result<Outcome<String, Refusal>, TransactionFailure> {
        let intent = InviteCreationIntent {
            candidates,
            use_count,
            for_account,
            created_at,
        };
        let target = TransactionTarget::Invite(InviteTarget::Candidates(
            intent.candidates.iter().cloned().map(InviteCode).collect(),
        ));
        self.store
            .transact(Operation::InviteCodeCreation, target, |view| {
                decide_invite_creation(view, &intent)
            })
    }

    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub(crate) fn list(&self) -> Result<Vec<InviteCodeRecord>, ServerFailure> {
        let records = self
            .store
            .read(|view| {
                let entries = view.list_kv(TABLE_INVITE_CODES)?;
                let mut records = Vec::with_capacity(entries.len());
                for (key, bytes) in entries {
                    let record: InviteCodeRecord =
                        serde_json::from_slice(&bytes).map_err(|err| {
                            PersistenceFailure::decode_with_source("decode invite code", &key, err)
                        })?;
                    records.push(record);
                }
                records.sort_by(|left, right| left.code.cmp(&right.code));
                Ok::<_, PersistenceFailure>(records)
            })
            .map_err(|err| {
                ServerFailure::new("invite_ledger_list", "invite store lock failed")
                    .with_source(err)
            })?
            .map_err(|err| {
                ServerFailure::new("invite_ledger_list", "invite codes listing failed")
                    .with_source(err)
            })?;
        Ok(records)
    }

    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub(crate) fn disable(
        &self,
        codes: Vec<String>,
        accounts: Vec<String>,
        target_dids: Vec<Did>,
    ) -> Result<Outcome<u64, Refusal>, TransactionFailure> {
        let intent = InviteDisableIntent { codes, accounts };
        let target = TransactionTarget::Invite(InviteTarget::Request {
            codes: intent.codes.iter().cloned().map(InviteCode).collect(),
            accounts: target_dids,
        });
        self.store
            .transact(Operation::InviteCodeDisable, target, |view| {
                decide_invite_disable(view, &intent)
            })
    }

    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub(crate) fn stats_from_entries(
        invite_entries: &[(String, Vec<u8>)],
    ) -> Result<InviteStats, ServerFailure> {
        let mut active = 0u64;
        for (key, bytes) in invite_entries {
            let record: InviteCodeRecord = serde_json::from_slice(bytes).map_err(|err| {
                ServerFailure::new("invite_ledger_stats", "invite code decoding failed")
                    .with_subject(key.clone())
                    .with_source(err)
            })?;
            if !record.disabled && record.available > 0 {
                active += 1;
            }
        }
        Ok(InviteStats {
            total: invite_entries.len() as u64,
            active,
        })
    }

    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub(crate) fn stats(&self) -> Result<InviteStats, ServerFailure> {
        let entries = self
            .store
            .read(|view| view.list_kv(TABLE_INVITE_CODES))
            .map_err(|err| {
                ServerFailure::new("invite_ledger_stats", "invite store lock failed")
                    .with_source(err)
            })?
            .map_err(|err| {
                ServerFailure::new("invite_ledger_stats", "invite codes reading failed")
                    .with_source(err)
            })?;
        Self::stats_from_entries(&entries)
    }

    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub(crate) fn admit(
        &self,
        did: &str,
        admission: &InviteAdmission,
    ) -> Result<Result<Option<InviteCodeRecord>, InviteCodeRejection>, ServerFailure> {
        self.store
            .read(|view| admit_in_view(view, did, admission))
            .map_err(|err| {
                ServerFailure::new("invite_ledger_admit", "invite store lock failed")
                    .with_source(err)
            })?
            .map_err(|err| {
                ServerFailure::new("invite_ledger_admit", "invite code lookup failed")
                    .with_source(err)
            })
    }

    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub(crate) fn reserve(
        &self,
        did: &str,
        code: Option<&str>,
        reserved_at: &str,
    ) -> Result<Result<(), InviteCodeRejection>, ServerFailure> {
        let admission = InviteAdmission::Required {
            presented: code.map(str::to_owned),
        };
        let target_code = code.unwrap_or("").to_owned();
        let outcome = self
            .store
            .transact(
                Operation::AccountCreation,
                TransactionTarget::Invite(InviteTarget::Request {
                    codes: vec![InviteCode(target_code)],
                    accounts: Vec::new(),
                }),
                |view| match admit_in_view(view, did, &admission)? {
                    Ok(Some(record)) => {
                        crate::core::pause_at(crate::core::PausePoint::InviteRead);
                        let op = reserve_invite_code(&record, did, reserved_at)?;
                        crate::core::pause_at(crate::core::PausePoint::InviteDecided);
                        Ok(Decision {
                            writes: BatchPlan::new(vec![op]),
                            outcome: Outcome::Admit(()),
                        })
                    }
                    Ok(None) => Ok(Decision {
                        writes: BatchPlan::empty(),
                        outcome: Outcome::Admit(()),
                    }),
                    Err(rejection) => Ok(Decision {
                        writes: BatchPlan::empty(),
                        outcome: Outcome::Refuse(Refusal::InviteRefused {
                            operation: Operation::AccountCreation,
                            rejection,
                            source: "invite_ledger.reserve",
                        }),
                    }),
                },
            )
            .map_err(|err| {
                ServerFailure::new("invite_ledger_reserve", "invite code reservation failed")
                    .with_source(err)
            })?;
        match outcome {
            Outcome::Admit(()) => Ok(Ok(())),
            Outcome::Refuse(Refusal::InviteRefused { rejection, .. }) => Ok(Err(rejection)),
            Outcome::Refuse(_) => Err(ServerFailure::new(
                "invite_ledger_reserve",
                "unexpected refusal during invite reservation",
            )),
        }
    }

    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub(crate) fn release(&self, did: &str, code: &str) -> Result<(), ServerFailure> {
        let outcome = self
            .store
            .transact(
                Operation::AccountCreation,
                TransactionTarget::Invite(InviteTarget::Request {
                    codes: vec![InviteCode(code.to_owned())],
                    accounts: Vec::new(),
                }),
                |view| {
                    let Some(bytes) = view.get_kv(TABLE_INVITE_CODES, code)? else {
                        return Err(PersistenceFailure::decode(
                            "release invite code",
                            code,
                            "invite code is absent",
                        ));
                    };
                    let record: InviteCodeRecord =
                        serde_json::from_slice(&bytes).map_err(|err| {
                            PersistenceFailure::decode_with_source("decode invite code", code, err)
                        })?;
                    let op = release_invite_code(&record, did)?;
                    Ok(Decision {
                        writes: BatchPlan::new(vec![op]),
                        outcome: Outcome::<(), Refusal>::Admit(()),
                    })
                },
            )
            .map_err(|err| {
                ServerFailure::new("invite_ledger_release", "invite reservation release failed")
                    .with_source(err)
            })?;
        match outcome {
            Outcome::Admit(()) => Ok(()),
            Outcome::Refuse(_) => Err(ServerFailure::new(
                "invite_ledger_release",
                "unexpected refusal during invite release",
            )),
        }
    }

    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    pub(crate) fn consume(&self, did: &str, code: &str) -> Result<(), ServerFailure> {
        let outcome = self
            .store
            .transact(
                Operation::AccountCreation,
                TransactionTarget::Invite(InviteTarget::Request {
                    codes: vec![InviteCode(code.to_owned())],
                    accounts: Vec::new(),
                }),
                |view| {
                    let Some(bytes) = view.get_kv(TABLE_INVITE_CODES, code)? else {
                        return Err(PersistenceFailure::decode(
                            "consume invite code",
                            code,
                            "invite code is absent",
                        ));
                    };
                    let record: InviteCodeRecord =
                        serde_json::from_slice(&bytes).map_err(|err| {
                            PersistenceFailure::decode_with_source("decode invite code", code, err)
                        })?;
                    let op = consume_invite_code(&record, did)?;
                    Ok(Decision {
                        writes: BatchPlan::new(vec![op]),
                        outcome: Outcome::<(), Refusal>::Admit(()),
                    })
                },
            )
            .map_err(|err| {
                ServerFailure::new("invite_ledger_consume", "invite reservation consume failed")
                    .with_source(err)
            })?;
        match outcome {
            Outcome::Admit(()) => Ok(()),
            Outcome::Refuse(_) => Err(ServerFailure::new(
                "invite_ledger_consume",
                "unexpected refusal during invite consumption",
            )),
        }
    }
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn generate_invite_code() -> Result<String, ServerFailure> {
    let secret = neco_secp::SecretKey::generate().map_err(|err| {
        ServerFailure::new(
            "generate_invite_code",
            "invite code entropy generation failed",
        )
        .with_source(err)
    })?;
    let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, ..] = secret.to_bytes();
    Ok(format!(
        "pds-{}-{}-{}",
        crate::core::hex_lower(&[b0, b1, b2, b3]),
        crate::core::hex_lower(&[b4, b5, b6, b7]),
        crate::core::hex_lower(&[b8, b9, b10, b11]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(code: &str, available: u32, disabled: bool) -> InviteCodeRecord {
        InviteCodeRecord {
            code: code.to_owned(),
            available,
            disabled,
            for_account: None,
            uses: Vec::new(),
            created_at: "2026-10-15T10:00:00Z".to_owned(),
        }
    }

    #[test]
    fn admit_reports_each_rejection_reason() {
        let did = "did:plc:applicant000000000000000";

        let open = admit_invite_code(did, &InviteAdmission::Open, |_| None).expect("open");
        assert!(open.is_none());

        let missing_none =
            admit_invite_code(did, &InviteAdmission::Required { presented: None }, |_| {
                None
            })
            .expect_err("missing None");
        assert_eq!(
            missing_none,
            InviteCodeRejection::Missing {
                did: did.to_owned(),
            }
        );

        let missing_empty = admit_invite_code(
            did,
            &InviteAdmission::Required {
                presented: Some(String::new()),
            },
            |_| None,
        )
        .expect_err("missing empty");
        assert_eq!(
            missing_empty,
            InviteCodeRejection::Missing {
                did: did.to_owned(),
            }
        );

        let not_found = admit_invite_code(
            did,
            &InviteAdmission::Required {
                presented: Some("pds-missing".to_owned()),
            },
            |_| None,
        )
        .expect_err("not found");
        assert_eq!(
            not_found,
            InviteCodeRejection::NotFound {
                code: "pds-missing".to_owned(),
            }
        );

        let disabled = admit_invite_code(
            did,
            &InviteAdmission::Required {
                presented: Some("pds-disabled".to_owned()),
            },
            |code| Some(sample_record(code, 1, true)),
        )
        .expect_err("disabled");
        assert_eq!(
            disabled,
            InviteCodeRejection::Disabled {
                code: "pds-disabled".to_owned(),
            }
        );

        let exhausted = admit_invite_code(
            did,
            &InviteAdmission::Required {
                presented: Some("pds-exhausted".to_owned()),
            },
            |code| Some(sample_record(code, 0, false)),
        )
        .expect_err("exhausted");
        assert_eq!(
            exhausted,
            InviteCodeRejection::Exhausted {
                code: "pds-exhausted".to_owned(),
            }
        );

        let admitted = admit_invite_code(
            did,
            &InviteAdmission::Required {
                presented: Some("pds-valid".to_owned()),
            },
            |code| Some(sample_record(code, 2, false)),
        )
        .expect("admitted")
        .expect("record present");
        assert_eq!(admitted.code, "pds-valid");
    }
}
