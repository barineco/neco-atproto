// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

pub(crate) mod legacy;

use std::fmt;

use neco_atproto_core::{Datetime, Did};
use serde::{Deserialize, Serialize};

use crate::account::{
    AccountAuthorizationFailure, AccountAvailability, AccountObservationReceipt,
    KnownAccountStatus, PreservedAccountStatus,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Deactivation {
    pub at: String,
    pub delete_after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountDeclaration {
    pub did: Did,
    pub takedown: Option<String>,
    pub deactivation: Option<Deactivation>,
    pub suspended: bool,
    pub deleted_at: Option<String>,
    pub receipt: AccountObservationReceipt,
    pub lifecycle_revision: u64,
}

impl AccountDeclaration {
    pub(crate) fn initial(
        did: Did,
        endpoint: impl Into<String>,
    ) -> Result<Self, AccountAuthorizationFailure> {
        let receipt = AccountObservationReceipt::new(&did, endpoint, 1, true, None)?;
        Ok(Self {
            did,
            takedown: None,
            deactivation: None,
            suspended: false,
            deleted_at: None,
            receipt,
            lifecycle_revision: 1,
        })
    }

    pub(crate) fn validate(&self) -> Result<(), AccountAuthorizationFailure> {
        if self.receipt.did() != self.did.as_str() || self.lifecycle_revision == 0 {
            return Err(AccountAuthorizationFailure::invalid_observation());
        }
        if let Some(takedown) = &self.takedown {
            if takedown.is_empty() {
                return Err(AccountAuthorizationFailure::invalid_observation());
            }
        }
        if let Some(deactivation) = &self.deactivation {
            Datetime::new(&deactivation.at)
                .map_err(AccountAuthorizationFailure::invalid_observation_with_source)?;
        }
        if let Some(deleted_at) = &self.deleted_at {
            Datetime::new(deleted_at)
                .map_err(AccountAuthorizationFailure::invalid_observation_with_source)?;
        }
        let (active, status) = derive_status(self);
        let preserved = status.map(PreservedAccountStatus::Known);
        self.receipt
            .validate_availability(active, preserved.as_ref())?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AccountActor {
    Owner { did: Did },
    Administrator { identity: String },
}

impl AccountActor {
    pub(crate) fn capability_identity(&self) -> &str {
        match self {
            Self::Owner { did } => did.as_str(),
            Self::Administrator { identity } => identity,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SubjectStatusAttr {
    pub applied: bool,
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountAction {
    Activate,
    ClearTakedown,
    ClearDeactivation,
    Deactivate {
        delete_after: Option<String>,
    },
    Suspend,
    Takedown {
        #[serde(default)]
        reference: Option<String>,
    },
    Delete,
    SubjectStatus {
        takedown: Option<SubjectStatusAttr>,
        deactivated: Option<SubjectStatusAttr>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnerAction {
    Activate,
    Deactivate { delete_after: Option<String> },
    Delete,
}

impl OwnerAction {
    pub(crate) fn into_account_action(self) -> AccountAction {
        match self {
            Self::Activate => AccountAction::ClearDeactivation,
            Self::Deactivate { delete_after } => AccountAction::Deactivate { delete_after },
            Self::Delete => AccountAction::Delete,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AccountTransitionOutcome {
    Applied {
        next: AccountDeclaration,
        receipt: AccountObservationReceipt,
    },
    Unchanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountTransitionCondition {
    ActorNotPermitted,
    AccountDeleted,
    AdministrativeHold,
}

impl AccountTransitionCondition {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::ActorNotPermitted => "actor is not permitted for account action",
            Self::AccountDeleted => "account is already deleted",
            Self::AdministrativeHold => "account is under administrative hold",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountTransitionRefusal {
    ActorNotPermitted {
        did: Did,
        condition: AccountTransitionCondition,
    },
    AccountDeleted {
        did: Did,
        condition: AccountTransitionCondition,
    },
    AdministrativeHold {
        did: Did,
        condition: AccountTransitionCondition,
    },
}

impl AccountTransitionRefusal {
    pub fn did(&self) -> &Did {
        match self {
            Self::ActorNotPermitted { did, .. }
            | Self::AccountDeleted { did, .. }
            | Self::AdministrativeHold { did, .. } => did,
        }
    }

    pub fn condition(&self) -> AccountTransitionCondition {
        match self {
            Self::ActorNotPermitted { condition, .. }
            | Self::AccountDeleted { condition, .. }
            | Self::AdministrativeHold { condition, .. } => *condition,
        }
    }
}

impl fmt::Display for AccountTransitionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (did={})",
            self.condition().as_str(),
            self.did().as_str()
        )
    }
}

impl std::error::Error for AccountTransitionRefusal {}

#[derive(Debug)]
pub(crate) enum AccountTransitionFailure {
    Refused(AccountTransitionRefusal),
    Authorization(AccountAuthorizationFailure),
}

impl fmt::Display for AccountTransitionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => fmt::Display::fmt(refusal, f),
            Self::Authorization(cause) => fmt::Display::fmt(cause, f),
        }
    }
}

impl std::error::Error for AccountTransitionFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Refused(refusal) => Some(refusal),
            Self::Authorization(cause) => Some(cause),
        }
    }
}

pub(crate) fn derive_status(
    declaration: &AccountDeclaration,
) -> (bool, Option<KnownAccountStatus>) {
    if declaration.deleted_at.is_some() {
        (false, Some(KnownAccountStatus::Deleted))
    } else if declaration.takedown.is_some() {
        (false, Some(KnownAccountStatus::Takendown))
    } else if declaration.suspended {
        (false, Some(KnownAccountStatus::Suspended))
    } else if declaration.deactivation.is_some() {
        (false, Some(KnownAccountStatus::Deactivated))
    } else {
        (true, None)
    }
}

pub(crate) fn derive_availability(
    declaration: &AccountDeclaration,
) -> Result<AccountAvailability, AccountAuthorizationFailure> {
    declaration.validate()?;
    let (active, status) = derive_status(declaration);
    Ok(AccountAvailability::from_derived(
        active,
        status.map(PreservedAccountStatus::Known),
        declaration.receipt.clone(),
    ))
}

fn actor_permits(
    declaration: &AccountDeclaration,
    actor: &AccountActor,
    action: &AccountAction,
) -> bool {
    match actor {
        AccountActor::Administrator { identity } => {
            !identity.is_empty()
                && matches!(
                    action,
                    AccountAction::Activate
                        | AccountAction::ClearTakedown
                        | AccountAction::ClearDeactivation
                        | AccountAction::Deactivate { .. }
                        | AccountAction::Suspend
                        | AccountAction::Takedown { .. }
                        | AccountAction::SubjectStatus { .. }
                )
        }
        AccountActor::Owner { did } => {
            did == &declaration.did
                && matches!(
                    action,
                    AccountAction::Deactivate { .. }
                        | AccountAction::ClearDeactivation
                        | AccountAction::Delete
                )
        }
    }
}

fn apply_deactivation(
    current: &Option<Deactivation>,
    delete_after: &Option<String>,
    observed_at: &str,
) -> Option<Deactivation> {
    match current {
        Some(existing) => Some(Deactivation {
            at: existing.at.clone(),
            delete_after: delete_after.clone(),
        }),
        None => Some(Deactivation {
            at: observed_at.to_owned(),
            delete_after: delete_after.clone(),
        }),
    }
}

fn apply_takedown(
    current: &Option<String>,
    reference: &Option<String>,
    observed_at: &str,
) -> Option<String> {
    let target = reference
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| current.clone())
        .unwrap_or_else(|| observed_at.to_owned());
    Some(target)
}

pub(crate) fn transition_account(
    declaration: &AccountDeclaration,
    action: &AccountAction,
    actor: &AccountActor,
    observed_at: &str,
) -> Result<AccountTransitionOutcome, AccountTransitionFailure> {
    declaration
        .validate()
        .map_err(AccountTransitionFailure::Authorization)?;
    Datetime::new(observed_at)
        .map_err(AccountAuthorizationFailure::invalid_observation_with_source)
        .map_err(AccountTransitionFailure::Authorization)?;

    if !actor_permits(declaration, actor, action) {
        return Err(AccountTransitionFailure::Refused(
            AccountTransitionRefusal::ActorNotPermitted {
                did: declaration.did.clone(),
                condition: AccountTransitionCondition::ActorNotPermitted,
            },
        ));
    }

    if declaration.deleted_at.is_some() {
        return match action {
            AccountAction::Delete => Ok(AccountTransitionOutcome::Unchanged),
            _ => Err(AccountTransitionFailure::Refused(
                AccountTransitionRefusal::AccountDeleted {
                    did: declaration.did.clone(),
                    condition: AccountTransitionCondition::AccountDeleted,
                },
            )),
        };
    }

    let mut next = declaration.clone();
    match action {
        AccountAction::Activate => {
            next.takedown = None;
            next.suspended = false;
            next.deactivation = None;
        }
        AccountAction::ClearTakedown => {
            next.takedown = None;
        }
        AccountAction::ClearDeactivation => {
            next.deactivation = None;
        }
        AccountAction::Deactivate { delete_after } => {
            next.deactivation = apply_deactivation(&next.deactivation, delete_after, observed_at);
        }
        AccountAction::Suspend => {
            next.suspended = true;
        }
        AccountAction::Takedown { reference } => {
            next.takedown = apply_takedown(&next.takedown, reference, observed_at);
        }
        AccountAction::Delete => {
            next.deleted_at = Some(observed_at.to_owned());
        }
        AccountAction::SubjectStatus {
            takedown,
            deactivated,
        } => {
            if let Some(attr) = takedown {
                next.takedown = if attr.applied {
                    apply_takedown(&next.takedown, &attr.reference, observed_at)
                } else {
                    None
                };
            }
            if let Some(attr) = deactivated {
                next.deactivation = if attr.applied {
                    apply_deactivation(&next.deactivation, &None, observed_at)
                } else {
                    None
                };
            }
        }
    }

    let state_changed = next.takedown != declaration.takedown
        || next.deactivation != declaration.deactivation
        || next.suspended != declaration.suspended
        || next.deleted_at != declaration.deleted_at;
    if !state_changed {
        return Ok(AccountTransitionOutcome::Unchanged);
    }

    if matches!(actor, AccountActor::Owner { .. })
        && matches!(action, AccountAction::ClearDeactivation)
        && (declaration.takedown.is_some() || declaration.suspended)
    {
        return Err(AccountTransitionFailure::Refused(
            AccountTransitionRefusal::AdministrativeHold {
                did: declaration.did.clone(),
                condition: AccountTransitionCondition::AdministrativeHold,
            },
        ));
    }

    next.lifecycle_revision = declaration
        .lifecycle_revision
        .checked_add(1)
        .ok_or_else(AccountAuthorizationFailure::invalid_observation)
        .map_err(AccountTransitionFailure::Authorization)?;
    let next_observation_revision = declaration
        .receipt
        .observation_revision()
        .checked_add(1)
        .ok_or_else(AccountAuthorizationFailure::invalid_observation)
        .map_err(AccountTransitionFailure::Authorization)?;
    let (active, status) = derive_status(&next);
    let preserved = status.map(PreservedAccountStatus::Known);
    let receipt = AccountObservationReceipt::new(
        &declaration.did,
        declaration.receipt.endpoint(),
        next_observation_revision,
        active,
        preserved.as_ref(),
    )
    .map_err(AccountTransitionFailure::Authorization)?;
    next.receipt = receipt.clone();

    Ok(AccountTransitionOutcome::Applied { next, receipt })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_did() -> Did {
        Did::new("did:plc:lifecyclematrix000000000").expect("did")
    }

    fn build_declaration(
        takedown: Option<&str>,
        suspended: bool,
        deleted_at: Option<&str>,
        deactivation: Option<Deactivation>,
    ) -> AccountDeclaration {
        let did = test_did();
        let mut decl = AccountDeclaration {
            did: did.clone(),
            takedown: takedown.map(str::to_owned),
            deactivation,
            suspended,
            deleted_at: deleted_at.map(str::to_owned),
            receipt: AccountObservationReceipt::new(&did, "https://pds.example", 1, true, None)
                .expect("seed receipt"),
            lifecycle_revision: 3,
        };
        let (active, status) = derive_status(&decl);
        let preserved = status.map(PreservedAccountStatus::Known);
        decl.receipt = AccountObservationReceipt::new(
            &did,
            "https://pds.example",
            5,
            active,
            preserved.as_ref(),
        )
        .expect("derived receipt");
        decl
    }

    #[test]
    fn transition_matrix_covers_every_state_action_and_actor() {
        let did = test_did();
        let other_did = Did::new("did:plc:otherowner0000000000000").expect("other did");
        let observed_at = "2026-07-17T12:00:00Z";
        let existing_at = "2026-07-15T00:00:00Z";

        let takedowns = [None, Some("td-existing")];
        let suspendeds = [false, true];
        let deleteds = [None, Some("2026-07-16T00:00:00Z")];
        let deactivations = [
            None,
            Some(Deactivation {
                at: existing_at.to_owned(),
                delete_after: None,
            }),
            Some(Deactivation {
                at: existing_at.to_owned(),
                delete_after: Some("2026-08-15T00:00:00Z".to_owned()),
            }),
        ];

        let actions = vec![
            AccountAction::Activate,
            AccountAction::ClearTakedown,
            AccountAction::ClearDeactivation,
            AccountAction::Deactivate { delete_after: None },
            AccountAction::Deactivate {
                delete_after: Some("2026-08-15T00:00:00Z".to_owned()),
            },
            AccountAction::Deactivate {
                delete_after: Some("2026-09-01T00:00:00Z".to_owned()),
            },
            AccountAction::Suspend,
            AccountAction::Takedown { reference: None },
            AccountAction::Takedown {
                reference: Some("td-existing".to_owned()),
            },
            AccountAction::Takedown {
                reference: Some("td-new".to_owned()),
            },
            AccountAction::Delete,
            AccountAction::SubjectStatus {
                takedown: None,
                deactivated: None,
            },
            AccountAction::SubjectStatus {
                takedown: Some(SubjectStatusAttr {
                    applied: true,
                    reference: None,
                }),
                deactivated: None,
            },
            AccountAction::SubjectStatus {
                takedown: Some(SubjectStatusAttr {
                    applied: true,
                    reference: Some("td-new".to_owned()),
                }),
                deactivated: None,
            },
            AccountAction::SubjectStatus {
                takedown: Some(SubjectStatusAttr {
                    applied: false,
                    reference: None,
                }),
                deactivated: None,
            },
            AccountAction::SubjectStatus {
                takedown: None,
                deactivated: Some(SubjectStatusAttr {
                    applied: true,
                    reference: None,
                }),
            },
            AccountAction::SubjectStatus {
                takedown: None,
                deactivated: Some(SubjectStatusAttr {
                    applied: false,
                    reference: None,
                }),
            },
            AccountAction::SubjectStatus {
                takedown: Some(SubjectStatusAttr {
                    applied: true,
                    reference: Some("td-new".to_owned()),
                }),
                deactivated: Some(SubjectStatusAttr {
                    applied: true,
                    reference: None,
                }),
            },
            AccountAction::SubjectStatus {
                takedown: Some(SubjectStatusAttr {
                    applied: false,
                    reference: None,
                }),
                deactivated: Some(SubjectStatusAttr {
                    applied: false,
                    reference: None,
                }),
            },
        ];

        let actors = [
            AccountActor::Administrator {
                identity: "admin-actor-identity".to_owned(),
            },
            AccountActor::Owner { did: did.clone() },
        ];

        let mut state_count = 0usize;
        for td in &takedowns {
            for &susp in &suspendeds {
                for del in &deleteds {
                    for deact in &deactivations {
                        state_count += 1;
                        let decl = build_declaration(*td, susp, *del, deact.clone());

                        let (expected_active, expected_status) = if decl.deleted_at.is_some() {
                            (false, Some(KnownAccountStatus::Deleted))
                        } else if decl.takedown.is_some() {
                            (false, Some(KnownAccountStatus::Takendown))
                        } else if decl.suspended {
                            (false, Some(KnownAccountStatus::Suspended))
                        } else if decl.deactivation.is_some() {
                            (false, Some(KnownAccountStatus::Deactivated))
                        } else {
                            (true, None)
                        };
                        assert_eq!(
                            derive_status(&decl),
                            (expected_active, expected_status.clone())
                        );
                        let derived_avail =
                            derive_availability(&decl).expect("derive_availability");
                        assert_eq!(derived_avail.is_available(), expected_active);
                        assert_eq!(
                            derived_avail.status(),
                            expected_status.map(PreservedAccountStatus::Known).as_ref()
                        );

                        let wrong_owner = AccountActor::Owner {
                            did: other_did.clone(),
                        };
                        let wrong_res = transition_account(
                            &decl,
                            &AccountAction::Delete,
                            &wrong_owner,
                            observed_at,
                        );
                        assert!(matches!(
                            wrong_res,
                            Err(AccountTransitionFailure::Refused(
                                AccountTransitionRefusal::ActorNotPermitted {
                                    ref did,
                                    condition: AccountTransitionCondition::ActorNotPermitted,
                                }
                            )) if did == &decl.did
                        ));

                        for action in &actions {
                            for actor in &actors {
                                let res = transition_account(&decl, action, actor, observed_at);
                                let permitted = match actor {
                                    AccountActor::Administrator { .. } => {
                                        !matches!(action, AccountAction::Delete)
                                    }
                                    AccountActor::Owner { .. } => matches!(
                                        action,
                                        AccountAction::Deactivate { .. }
                                            | AccountAction::ClearDeactivation
                                            | AccountAction::Delete
                                    ),
                                };
                                if !permitted {
                                    assert!(matches!(
                                        res,
                                        Err(AccountTransitionFailure::Refused(
                                            AccountTransitionRefusal::ActorNotPermitted {
                                                did: ref ref_did,
                                                condition: AccountTransitionCondition::ActorNotPermitted,
                                            }
                                        )) if ref_did == &decl.did
                                    ));
                                    continue;
                                }

                                if decl.deleted_at.is_some() {
                                    if matches!(action, AccountAction::Delete) {
                                        assert!(matches!(
                                            res,
                                            Ok(AccountTransitionOutcome::Unchanged)
                                        ));
                                    } else {
                                        assert!(matches!(
                                            res,
                                            Err(AccountTransitionFailure::Refused(
                                                AccountTransitionRefusal::AccountDeleted {
                                                    did: ref ref_did,
                                                    condition: AccountTransitionCondition::AccountDeleted,
                                                }
                                            )) if ref_did == &decl.did
                                        ));
                                    }
                                    continue;
                                }

                                let mut exp_td = decl.takedown.clone();
                                let mut exp_susp = decl.suspended;
                                let mut exp_deact = decl.deactivation.clone();
                                let mut exp_del = decl.deleted_at.clone();
                                match action {
                                    AccountAction::Activate => {
                                        exp_td = None;
                                        exp_susp = false;
                                        exp_deact = None;
                                    }
                                    AccountAction::ClearTakedown => {
                                        exp_td = None;
                                    }
                                    AccountAction::ClearDeactivation => {
                                        exp_deact = None;
                                    }
                                    AccountAction::Deactivate { delete_after } => {
                                        exp_deact = Some(Deactivation {
                                            at: exp_deact.as_ref().map_or_else(
                                                || observed_at.to_owned(),
                                                |d| d.at.clone(),
                                            ),
                                            delete_after: delete_after.clone(),
                                        });
                                    }
                                    AccountAction::Suspend => {
                                        exp_susp = true;
                                    }
                                    AccountAction::Takedown { reference } => {
                                        exp_td = Some(
                                            reference
                                                .clone()
                                                .or_else(|| exp_td.clone())
                                                .unwrap_or_else(|| observed_at.to_owned()),
                                        );
                                    }
                                    AccountAction::Delete => {
                                        exp_del = Some(observed_at.to_owned());
                                    }
                                    AccountAction::SubjectStatus {
                                        takedown,
                                        deactivated,
                                    } => {
                                        if let Some(attr) = takedown {
                                            exp_td = if attr.applied {
                                                Some(
                                                    attr.reference
                                                        .clone()
                                                        .or_else(|| exp_td.clone())
                                                        .unwrap_or_else(|| observed_at.to_owned()),
                                                )
                                            } else {
                                                None
                                            };
                                        }
                                        if let Some(attr) = deactivated {
                                            exp_deact = if attr.applied {
                                                Some(Deactivation {
                                                    at: exp_deact.as_ref().map_or_else(
                                                        || observed_at.to_owned(),
                                                        |d| d.at.clone(),
                                                    ),
                                                    delete_after: None,
                                                })
                                            } else {
                                                None
                                            };
                                        }
                                    }
                                }

                                let changed = exp_td != decl.takedown
                                    || exp_susp != decl.suspended
                                    || exp_deact != decl.deactivation
                                    || exp_del != decl.deleted_at;

                                if !changed {
                                    assert!(matches!(res, Ok(AccountTransitionOutcome::Unchanged)));
                                    continue;
                                }

                                if matches!(actor, AccountActor::Owner { .. })
                                    && matches!(action, AccountAction::ClearDeactivation)
                                    && (decl.takedown.is_some() || decl.suspended)
                                {
                                    assert!(matches!(
                                        res,
                                        Err(AccountTransitionFailure::Refused(
                                            AccountTransitionRefusal::AdministrativeHold {
                                                did: ref ref_did,
                                                condition: AccountTransitionCondition::AdministrativeHold,
                                            }
                                        )) if ref_did == &decl.did
                                    ));
                                    continue;
                                }

                                let Ok(AccountTransitionOutcome::Applied { next, receipt }) = res
                                else {
                                    panic!("expected Applied for state={decl:?}, action={action:?}, actor={actor:?}, got {res:?}");
                                };
                                assert_eq!(next.takedown, exp_td);
                                assert_eq!(next.suspended, exp_susp);
                                assert_eq!(next.deactivation, exp_deact);
                                assert_eq!(next.deleted_at, exp_del);
                                assert_eq!(next.lifecycle_revision, decl.lifecycle_revision + 1);
                                assert_eq!(
                                    next.receipt.observation_revision(),
                                    decl.receipt.observation_revision() + 1
                                );
                                assert_eq!(next.receipt, receipt);

                                if matches!(action, AccountAction::ClearTakedown) {
                                    assert_eq!(next.deactivation, decl.deactivation);
                                }
                                if matches!(action, AccountAction::Delete) {
                                    assert_eq!(next.takedown, decl.takedown);
                                    assert_eq!(next.suspended, decl.suspended);
                                    assert_eq!(next.deactivation, decl.deactivation);
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(state_count, 24);
    }
}
