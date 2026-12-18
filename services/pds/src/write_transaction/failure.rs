// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::fmt;
use std::ops::RangeInclusive;

use neco_atproto_core::{Cid, Did, Handle};
use neco_atproto_server_core::context::InviteCodeRejection;

use crate::persistent_state::PersistenceFailure;
use crate::write_transaction::plan::BatchPlan;

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    AccountCreation,
    InviteCodeCreation,
    InviteCodeDisable,
    AuthorityReceipt,
    SessionCreation,
    SessionDeletion,
    OAuthRecords,
    HostingReceipt,
    IdentityEvent,
    AccountTransition,
    RepositoryCommit,
    InactiveImport,
    PlcGenesis,
    PlcUpdate,
    PlcOperationToken,
    AccountDeletionToken,
    Preferences,
    BlobRegistration,
    EventGeneration,
    EventImport,
    LegacyJournalCompletion,
    AccountLifecycleMigration,
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AccountCreation => "AccountCreation",
            Self::InviteCodeCreation => "InviteCodeCreation",
            Self::InviteCodeDisable => "InviteCodeDisable",
            Self::AuthorityReceipt => "AuthorityReceipt",
            Self::SessionCreation => "SessionCreation",
            Self::SessionDeletion => "SessionDeletion",
            Self::OAuthRecords => "OAuthRecords",
            Self::HostingReceipt => "HostingReceipt",
            Self::IdentityEvent => "IdentityEvent",
            Self::AccountTransition => "AccountTransition",
            Self::RepositoryCommit => "RepositoryCommit",
            Self::InactiveImport => "InactiveImport",
            Self::PlcGenesis => "PlcGenesis",
            Self::PlcUpdate => "PlcUpdate",
            Self::PlcOperationToken => "PlcOperationToken",
            Self::AccountDeletionToken => "AccountDeletionToken",
            Self::Preferences => "Preferences",
            Self::BlobRegistration => "BlobRegistration",
            Self::EventGeneration => "EventGeneration",
            Self::EventImport => "EventImport",
            Self::LegacyJournalCompletion => "LegacyJournalCompletion",
            Self::AccountLifecycleMigration => "AccountLifecycleMigration",
        })
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InviteCode(pub(crate) String);

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Provenanced<T> {
    pub(crate) value: T,
    pub(crate) source: &'static str,
}

#[allow(dead_code)]
impl<T> Provenanced<T> {
    pub(crate) fn new(value: T, source: &'static str) -> Self {
        Self { value, source }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    AccountExists {
        operation: Operation,
        did: Provenanced<Did>,
        existing_handle: String,
    },
    HandleTaken {
        operation: Operation,
        handle: Provenanced<Handle>,
        existing_did: String,
    },
    InviteRefused {
        operation: Operation,
        rejection: InviteCodeRejection,
        source: &'static str,
    },
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OAuthRefusal {
    pub(crate) operation: Operation,
    pub(crate) status: u16,
    pub(crate) error: &'static str,
    pub(crate) description: &'static str,
    pub(crate) dpop_nonce: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome<A, R> {
    Admit(A),
    Refuse(R),
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decision<A, R> {
    pub(crate) writes: BatchPlan,
    pub(crate) outcome: Outcome<A, R>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InviteTarget {
    Candidates(Vec<InviteCode>),
    Request {
        codes: Vec<InviteCode>,
        accounts: Vec<Did>,
    },
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OAuthKeyTarget {
    ParRequest(String),
    AuthCode(String),
    Token(String),
    DpopNonce(String),
    DpopJti(String),
    Subject(String),
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TransactionTarget {
    Repo(Did),
    Account(Did),
    Handle(Handle),
    Invite(InviteTarget),
    Blob(Cid),
    OAuth(OAuthKeyTarget),
    HostingAction(String),
    StoreMeta,
    LegacyJournal {
        repo_did: Option<Did>,
        account_did: Option<Did>,
    },
}

impl fmt::Display for TransactionTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Repo(did) => write!(f, "repo({})", did.as_str()),
            Self::Account(did) => write!(f, "account({})", did.as_str()),
            Self::Handle(handle) => write!(f, "handle({})", handle.as_str()),
            Self::Invite(InviteTarget::Candidates(candidates)) => {
                write!(f, "invite(candidates={})", candidates.len())
            }
            Self::Invite(InviteTarget::Request { codes, accounts }) => {
                write!(
                    f,
                    "invite(codes={}, accounts={})",
                    codes.len(),
                    accounts.len()
                )
            }
            Self::Blob(cid) => write!(f, "blob({})", cid.as_str()),
            Self::OAuth(OAuthKeyTarget::ParRequest(id)) => write!(f, "oauth(par:{id})"),
            Self::OAuth(OAuthKeyTarget::AuthCode(id)) => write!(f, "oauth(code:{id})"),
            Self::OAuth(OAuthKeyTarget::Token(id)) => write!(f, "oauth(token:{id})"),
            Self::OAuth(OAuthKeyTarget::DpopNonce(id)) => write!(f, "oauth(nonce:{id})"),
            Self::OAuth(OAuthKeyTarget::DpopJti(id)) => write!(f, "oauth(jti:{id})"),
            Self::OAuth(OAuthKeyTarget::Subject(id)) => write!(f, "oauth(subject:{id})"),
            Self::HostingAction(id) => write!(f, "hosting_action({id})"),
            Self::StoreMeta => f.write_str("store_meta"),
            Self::LegacyJournal {
                repo_did,
                account_did,
            } => write!(
                f,
                "legacy_journal(repo={:?}, account={:?})",
                repo_did.as_ref().map(Did::as_str),
                account_did.as_ref().map(Did::as_str)
            ),
        }
    }
}

#[derive(Debug)]
pub(crate) enum TransactionFailure {
    Read {
        operation: Operation,
        target: TransactionTarget,
        source: PersistenceFailure,
    },
    Commit {
        operation: Operation,
        target: TransactionTarget,
        source: PersistenceFailure,
    },
    CommitEvents {
        operation: Operation,
        target: TransactionTarget,
        seq_range: RangeInclusive<u64>,
        source: PersistenceFailure,
    },
}

impl fmt::Display for TransactionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read {
                operation,
                target,
                source,
            } => write!(
                f,
                "transaction read failed during {operation} for {target}: {source}"
            ),
            Self::Commit {
                operation,
                target,
                source,
            } => write!(
                f,
                "transaction commit failed during {operation} for {target}: {source}"
            ),
            Self::CommitEvents {
                operation,
                target,
                seq_range,
                source,
            } => write!(
                f,
                "transaction event commit failed during {operation} for {target} (seq {}..={}): {source}",
                seq_range.start(),
                seq_range.end()
            ),
        }
    }
}

impl std::error::Error for TransactionFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read { source, .. }
            | Self::Commit { source, .. }
            | Self::CommitEvents { source, .. } => Some(source),
        }
    }
}
