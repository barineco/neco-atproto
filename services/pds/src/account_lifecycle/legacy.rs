// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use neco_atproto_core::{Datetime, Did, Handle};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::account::{AccountAvailability, AccountObservationReceipt, PreservedAccountStatus};
use crate::account_lifecycle::{
    derive_availability, AccountAction, AccountDeclaration, Deactivation,
};
use crate::persistent_state::{AccountTransitionJournal, PersistenceFailure};
use crate::storage_ports::{MetadataBatchOp, TABLE_ACCOUNTS, TABLE_ACCOUNT_TRANSITION_RECEIPTS};
use crate::store_adapter::PdsStoreAdapter;
use crate::write_transaction::{
    BatchPlan, Decision, Operation, Outcome, TransactionFailure, TransactionTarget, TransactionView,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MigrationReport {
    pub(crate) migrated_accounts: usize,
}

#[derive(Debug)]
pub(crate) enum MigrationFailure {
    RejectedAccounts(Vec<(String, String)>),
    Storage(TransactionFailure),
}

impl fmt::Display for MigrationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RejectedAccounts(failures) => {
                let dids = failures
                    .iter()
                    .map(|(did, _)| did.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let details = failures
                    .iter()
                    .map(|(did, reason)| format!("{did}: {reason}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                write!(
                    f,
                    "legacy account migration rejected DIDs [{dids}]: {details}"
                )
            }
            Self::Storage(source) => write!(f, "legacy account migration failed: {source}"),
        }
    }
}

impl std::error::Error for MigrationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::RejectedAccounts(_) => None,
            Self::Storage(source) => Some(source),
        }
    }
}

#[derive(Debug, Deserialize)]
enum LegacyKnownStatus {
    Takendown,
    Suspended,
    Deactivated,
    Deleted,
    Desynchronized,
    Throttled,
}

#[derive(Debug, Deserialize)]
enum LegacyPreservedStatus {
    Known(LegacyKnownStatus),
    Unknown(String),
}

#[derive(Debug, Deserialize)]
enum LegacyAccountAvailability {
    Available {
        status: Option<LegacyPreservedStatus>,
        receipt: AccountObservationReceipt,
    },
    Unavailable {
        status: Option<LegacyPreservedStatus>,
        receipt: AccountObservationReceipt,
    },
}

impl LegacyAccountAvailability {
    fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }

    fn status(&self) -> Option<&LegacyPreservedStatus> {
        match self {
            Self::Available { status, .. } | Self::Unavailable { status, .. } => status.as_ref(),
        }
    }

    fn receipt(&self) -> &AccountObservationReceipt {
        match self {
            Self::Available { receipt, .. } | Self::Unavailable { receipt, .. } => receipt,
        }
    }

    fn into_wire_status(status: &LegacyPreservedStatus) -> PreservedAccountStatus {
        match status {
            LegacyPreservedStatus::Known(known) => match known {
                LegacyKnownStatus::Takendown => {
                    PreservedAccountStatus::Known(crate::account::KnownAccountStatus::Takendown)
                }
                LegacyKnownStatus::Suspended => {
                    PreservedAccountStatus::Known(crate::account::KnownAccountStatus::Suspended)
                }
                LegacyKnownStatus::Deactivated => {
                    PreservedAccountStatus::Known(crate::account::KnownAccountStatus::Deactivated)
                }
                LegacyKnownStatus::Deleted => {
                    PreservedAccountStatus::Known(crate::account::KnownAccountStatus::Deleted)
                }
                LegacyKnownStatus::Desynchronized => PreservedAccountStatus::Known(
                    crate::account::KnownAccountStatus::Desynchronized,
                ),
                LegacyKnownStatus::Throttled => {
                    PreservedAccountStatus::Known(crate::account::KnownAccountStatus::Throttled)
                }
            },
            LegacyPreservedStatus::Unknown(value) => PreservedAccountStatus::Unknown(value.clone()),
        }
    }

    fn validate_receipt(&self, expected_did: &str) -> Result<(), String> {
        let receipt = self.receipt();
        if receipt.did() != expected_did {
            return Err("availability receipt DID differs from account".to_owned());
        }
        let preserved = self.status().map(Self::into_wire_status);
        receipt
            .validate_availability(self.is_available(), preserved.as_ref())
            .map_err(|err| format!("availability receipt is invalid: {err}"))
    }
}

#[derive(Debug, Clone)]
struct LegacyReceiptSummary {
    transition_time: String,
    active: bool,
    status: Option<String>,
    takedown_reference: Option<String>,
}

fn extract_takedown_reference(action: &Value) -> Option<String> {
    let reference = action
        .get("Takedown")
        .and_then(|v| v.get("reference"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if reference.is_some() {
        return reference;
    }
    action
        .get("SubjectStatus")
        .and_then(|v| v.get("takedown"))
        .filter(|v| v.get("applied").and_then(Value::as_bool) == Some(true))
        .and_then(|v| v.get("ref"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn decode_legacy_receipts(
    raw_receipts: Vec<(String, Vec<u8>)>,
) -> Result<BTreeMap<(String, u64), LegacyReceiptSummary>, PersistenceFailure> {
    let mut out = BTreeMap::new();
    for (key, bytes) in raw_receipts {
        let value: Value = serde_json::from_slice(&bytes).map_err(|err| {
            PersistenceFailure::decode_with_source("decode transition receipt", &key, err)
        })?;
        let availability_val = value.get("availability").ok_or_else(|| {
            PersistenceFailure::decode(
                "decode transition receipt",
                &key,
                "availability field is absent",
            )
        })?;
        let availability: AccountAvailability = serde_json::from_value(availability_val.clone())
            .map_err(|err| {
                PersistenceFailure::decode_with_source(
                    "decode transition receipt availability",
                    &key,
                    err,
                )
            })?;
        let did = availability.receipt().did().to_owned();
        let revision = value
            .get("result_observation_revision")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                PersistenceFailure::decode(
                    "decode transition receipt",
                    &key,
                    "result_observation_revision is absent",
                )
            })?;
        let transition_time = value
            .get("transition_time")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                PersistenceFailure::decode(
                    "decode transition receipt",
                    &key,
                    "transition_time is absent",
                )
            })?
            .to_owned();
        let action = value.get("action").unwrap_or(&Value::Null);
        let summary = LegacyReceiptSummary {
            transition_time,
            active: availability.is_available(),
            status: availability.status().map(|s| s.as_wire().to_owned()),
            takedown_reference: extract_takedown_reference(action),
        };
        out.insert((did, revision), summary);
    }
    Ok(out)
}

fn collect_earliest_event_times(
    view: &TransactionView<'_>,
) -> Result<BTreeMap<String, String>, PersistenceFailure> {
    let events = view.all_events()?;
    let mut earliest = BTreeMap::new();
    for event in events {
        for did in event.coverage().repositories() {
            earliest
                .entry(did.clone())
                .or_insert_with(|| event.sequenced_at().to_owned());
        }
    }
    Ok(earliest)
}

fn require_transition_receipt<'a>(
    receipts: &'a BTreeMap<(String, u64), LegacyReceiptSummary>,
    did: &str,
    observation_revision: u64,
    expected_status: &str,
) -> Result<&'a LegacyReceiptSummary, String> {
    let summary = receipts
        .get(&(did.to_owned(), observation_revision))
        .ok_or_else(|| {
            format!(
                "missing transition receipt for status '{expected_status}' at observation revision {observation_revision}"
            )
        })?;
    if summary.active || summary.status.as_deref() != Some(expected_status) {
        return Err(format!(
            "transition receipt at observation revision {observation_revision} does not match status '{expected_status}'"
        ));
    }
    Datetime::new(&summary.transition_time)
        .map_err(|err| format!("transition receipt time is invalid: {err}"))?;
    Ok(summary)
}

fn validate_optional_datetime(
    value: Option<&Value>,
    field: &str,
) -> Result<Option<String>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            Datetime::new(text).map_err(|err| format!("{field} is not a valid datetime: {err}"))?;
            Ok(Some(text.clone()))
        }
        Some(_) => Err(format!("{field} must be a string datetime")),
    }
}

fn convert_legacy_account(
    did_key: &str,
    bytes: &[u8],
    receipts: &BTreeMap<(String, u64), LegacyReceiptSummary>,
    earliest_events: &BTreeMap<String, String>,
) -> Result<Vec<u8>, String> {
    let mut root: Map<String, Value> = serde_json::from_slice::<Value>(bytes)
        .map_err(|err| format!("invalid account JSON: {err}"))?
        .as_object()
        .cloned()
        .ok_or_else(|| "account record is not a JSON object".to_owned())?;

    let stored_did = root
        .get("did")
        .and_then(Value::as_str)
        .ok_or_else(|| "did field is absent".to_owned())?;
    if stored_did != did_key {
        return Err("account did differs from storage key".to_owned());
    }
    let did = Did::new(stored_did).map_err(|err| format!("invalid did: {err}"))?;

    let handle = root
        .get("handle")
        .and_then(Value::as_str)
        .ok_or_else(|| "handle field is absent".to_owned())?;
    Handle::new(handle).map_err(|err| format!("invalid handle: {err}"))?;

    if root.get("passwordHash").and_then(Value::as_str).is_none() {
        return Err("passwordHash field is absent".to_owned());
    }

    let lifecycle_revision = root
        .get("lifecycleRevision")
        .and_then(Value::as_u64)
        .ok_or_else(|| "lifecycleRevision field is absent or invalid".to_owned())?;
    if lifecycle_revision == 0 {
        return Err("lifecycleRevision must be non-zero".to_owned());
    }

    let availability_value = root
        .get("availability")
        .cloned()
        .ok_or_else(|| "availability field is absent".to_owned())?;
    let legacy_availability: LegacyAccountAvailability = serde_json::from_value(availability_value)
        .map_err(|err| format!("invalid availability structure: {err}"))?;
    legacy_availability.validate_receipt(did_key)?;

    let scheduled_delete_after =
        validate_optional_datetime(root.get("scheduledDeleteAfter"), "scheduledDeleteAfter")?;

    let credentials_revoked = match root.get("credentialsRevoked") {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err("credentialsRevoked must be a boolean".to_owned()),
    };

    let indexed_at = match root.get("indexedAt") {
        Some(Value::String(text)) => {
            Datetime::new(text).map_err(|err| format!("indexedAt is invalid: {err}"))?;
            text.clone()
        }
        Some(Value::Null) | None => {
            let earliest = earliest_events.get(did_key).ok_or_else(|| {
                "indexedAt is absent and no durable event covers this DID".to_owned()
            })?;
            Datetime::new(earliest)
                .map_err(|err| format!("earliest event timestamp is invalid: {err}"))?;
            earliest.clone()
        }
        Some(_) => return Err("indexedAt must be a string datetime".to_owned()),
    };

    let obs_revision = legacy_availability.receipt().observation_revision();
    let (takedown, deactivation, suspended, deleted_at) = match (
        legacy_availability.is_available(),
        legacy_availability.status(),
    ) {
        (true, None) => (None, None, false, None),
        (true, Some(_)) => {
            return Err("available account cannot carry a non-empty legacy status".to_owned());
        }
        (false, None) => {
            return Err(
                "unavailable account without a legacy status cannot be migrated".to_owned(),
            );
        }
        (false, Some(LegacyPreservedStatus::Unknown(label))) => {
            return Err(format!(
                "unknown legacy status '{label}' cannot be migrated"
            ));
        }
        (false, Some(LegacyPreservedStatus::Known(known))) => match known {
            LegacyKnownStatus::Desynchronized => {
                return Err("legacy status 'desynchronized' cannot be migrated".to_owned());
            }
            LegacyKnownStatus::Throttled => {
                return Err("legacy status 'throttled' cannot be migrated".to_owned());
            }
            LegacyKnownStatus::Takendown => {
                let summary =
                    require_transition_receipt(receipts, did_key, obs_revision, "takendown")?;
                let reference = summary
                    .takedown_reference
                    .clone()
                    .unwrap_or_else(|| summary.transition_time.clone());
                (Some(reference), None, false, None)
            }
            LegacyKnownStatus::Suspended => {
                let _summary =
                    require_transition_receipt(receipts, did_key, obs_revision, "suspended")?;
                (None, None, true, None)
            }
            LegacyKnownStatus::Deactivated => {
                let summary =
                    require_transition_receipt(receipts, did_key, obs_revision, "deactivated")?;
                (
                    None,
                    Some(Deactivation {
                        at: summary.transition_time.clone(),
                        delete_after: scheduled_delete_after,
                    }),
                    false,
                    None,
                )
            }
            LegacyKnownStatus::Deleted => {
                let summary =
                    require_transition_receipt(receipts, did_key, obs_revision, "deleted")?;
                (None, None, false, Some(summary.transition_time.clone()))
            }
        },
    };

    if credentials_revoked != deleted_at.is_some() {
        return Err("credentialsRevoked disagrees with derived deletion state".to_owned());
    }

    let declaration = AccountDeclaration {
        did,
        takedown,
        deactivation,
        suspended,
        deleted_at,
        receipt: legacy_availability.receipt().clone(),
        lifecycle_revision,
    };
    derive_availability(&declaration)
        .map_err(|err| format!("derived availability check failed: {err}"))?;

    root.remove("availability");
    root.remove("lifecycle");
    root.remove("lifecycleRevision");
    root.remove("scheduledDeleteAfter");
    root.remove("credentialsRevoked");
    root.insert("indexedAt".to_owned(), Value::String(indexed_at));
    root.insert(
        "stateDeclaration".to_owned(),
        serde_json::to_value(&declaration)
            .map_err(|err| format!("encode stateDeclaration: {err}"))?,
    );

    serde_json::to_vec(&Value::Object(root))
        .map_err(|err| format!("encode migrated account: {err}"))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyInviteUse {
    used_by: String,
    used_at: String,
    state: Option<crate::admin::InviteUseState>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyInviteCodeRecord {
    code: String,
    available: u32,
    disabled: bool,
    for_account: Option<String>,
    uses: Vec<LegacyInviteUse>,
    created_at: String,
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
fn convert_legacy_invite(code_key: &str, bytes: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let legacy: LegacyInviteCodeRecord =
        serde_json::from_slice(bytes).map_err(|err| format!("invalid invite JSON: {err}"))?;
    if legacy.code != code_key {
        return Err("invite code differs from storage key".to_owned());
    }
    let needs_migration = legacy.uses.iter().any(|entry| entry.state.is_none());
    if !needs_migration {
        return Ok(None);
    }
    let migrated = crate::admin::InviteCodeRecord {
        code: legacy.code,
        available: legacy.available,
        disabled: legacy.disabled,
        for_account: legacy.for_account,
        uses: legacy
            .uses
            .into_iter()
            .map(|entry| crate::admin::InviteUse {
                used_by: entry.used_by,
                used_at: entry.used_at,
                state: match entry.state {
                    Some(state) => state,
                    None => crate::admin::InviteUseState::Consumed,
                },
            })
            .collect(),
        created_at: legacy.created_at,
    };
    serde_json::to_vec(&migrated)
        .map(Some)
        .map_err(|err| format!("encode migrated invite: {err}"))
}

pub(crate) type LegacyInviteMigrationResult = Result<Vec<MetadataBatchOp>, Vec<(String, String)>>;

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn migrate_legacy_invites(
    view: &TransactionView<'_>,
) -> Result<LegacyInviteMigrationResult, PersistenceFailure> {
    let entries = view.list_kv(crate::storage_ports::TABLE_INVITE_CODES)?;
    let mut ops = Vec::new();
    let mut failures = Vec::new();
    for (code_key, bytes) in entries {
        match convert_legacy_invite(&code_key, &bytes) {
            Ok(Some(migrated_bytes)) => {
                ops.push(MetadataBatchOp::Put {
                    table: crate::storage_ports::TABLE_INVITE_CODES,
                    key: code_key,
                    value: migrated_bytes,
                });
            }
            Ok(None) => {}
            Err(reason) => {
                failures.push((code_key, reason));
            }
        }
    }
    if failures.is_empty() {
        Ok(Ok(ops))
    } else {
        Ok(Err(failures))
    }
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn migrate_legacy_accounts(
    store: &PdsStoreAdapter,
) -> Result<MigrationReport, MigrationFailure> {
    let outcome = store
        .transact(
            Operation::AccountLifecycleMigration,
            TransactionTarget::StoreMeta,
            |view| {
                let account_rows = view.list_kv(TABLE_ACCOUNTS)?;
                let mut pending = Vec::new();
                for (did_key, bytes) in account_rows {
                    let needs_migration = match serde_json::from_slice::<Value>(&bytes) {
                        Ok(value) => value.get("stateDeclaration").is_none(),
                        Err(_) => true,
                    };
                    if needs_migration {
                        pending.push((did_key, bytes));
                    }
                }
                let (invite_ops, invite_failures) = match migrate_legacy_invites(view)? {
                    Ok(ops) => (ops, Vec::new()),
                    Err(failures) => (Vec::new(), failures),
                };
                if pending.is_empty() && invite_ops.is_empty() && invite_failures.is_empty() {
                    return Ok(Decision {
                        writes: BatchPlan::empty(),
                        outcome: Outcome::Admit(MigrationReport {
                            migrated_accounts: 0,
                        }),
                    });
                }

                let mut ops = Vec::with_capacity(pending.len() + invite_ops.len());
                let mut failures = Vec::new();
                let mut migrated_dids = BTreeSet::new();

                if !pending.is_empty() {
                    let receipts =
                        decode_legacy_receipts(view.list_kv(TABLE_ACCOUNT_TRANSITION_RECEIPTS)?)?;
                    let earliest_events = collect_earliest_event_times(view)?;

                    for (did_key, bytes) in pending {
                        match convert_legacy_account(&did_key, &bytes, &receipts, &earliest_events)
                        {
                            Ok(migrated_bytes) => {
                                migrated_dids.insert(did_key.clone());
                                ops.push(MetadataBatchOp::Put {
                                    table: TABLE_ACCOUNTS,
                                    key: did_key,
                                    value: migrated_bytes,
                                });
                            }
                            Err(reason) => {
                                failures.push((did_key, reason));
                            }
                        }
                    }
                }

                failures.extend(invite_failures);

                if !failures.is_empty() {
                    return Ok(Decision {
                        writes: BatchPlan::empty(),
                        outcome: Outcome::Refuse(failures),
                    });
                }

                ops.extend(invite_ops);

                Ok(Decision {
                    writes: BatchPlan::new(ops),
                    outcome: Outcome::Admit(MigrationReport {
                        migrated_accounts: migrated_dids.len(),
                    }),
                })
            },
        )
        .map_err(MigrationFailure::Storage)?;

    match outcome {
        Outcome::Admit(report) => Ok(report),
        Outcome::Refuse(failures) => Err(MigrationFailure::RejectedAccounts(failures)),
    }
}

pub(crate) fn migrate_validate_legacy_account_journal(
    journal: &AccountTransitionJournal,
) -> Result<(), PersistenceFailure> {
    let did = journal.did();
    let stored: Value = serde_json::from_slice(journal.account_bytes()).map_err(|error| {
        PersistenceFailure::decode_with_source("decode legacy journal account", did, error)
    })?;
    let stored_did = stored.get("did").and_then(Value::as_str).ok_or_else(|| {
        PersistenceFailure::decode("validate legacy account", did, "did is absent")
    })?;
    if stored_did != did {
        return Err(PersistenceFailure::decode(
            "validate legacy account",
            did,
            "account DID is inconsistent",
        ));
    }
    Did::new(stored_did).map_err(|err| {
        PersistenceFailure::decode_with_source("validate legacy account", did, err)
    })?;
    let handle = stored
        .get("handle")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            PersistenceFailure::decode("validate legacy account", did, "handle is absent")
        })?;
    Handle::new(handle).map_err(|err| {
        PersistenceFailure::decode_with_source("validate legacy account", did, err)
    })?;
    if stored.get("passwordHash").and_then(Value::as_str).is_none() {
        return Err(PersistenceFailure::decode(
            "validate legacy account",
            did,
            "passwordHash is absent",
        ));
    }
    let availability: AccountAvailability =
        serde_json::from_value(stored.get("availability").cloned().ok_or_else(|| {
            PersistenceFailure::inconsistent_journal("account journal availability is absent")
        })?)
        .map_err(|error| {
            PersistenceFailure::decode_with_source("decode legacy journal availability", did, error)
        })?;
    availability.validate().map_err(|error| {
        PersistenceFailure::decode_with_source("validate legacy journal availability", did, error)
    })?;
    if availability.receipt().did() != did || &availability != journal.receipt().availability() {
        return Err(PersistenceFailure::inconsistent_journal(
            "legacy journal account availability differs from receipt",
        ));
    }

    let lifecycle_revision = stored
        .get("lifecycleRevision")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            PersistenceFailure::decode(
                "validate legacy authority receipt",
                did,
                "account lifecycleRevision is absent",
            )
        })?;
    let authority: Value =
        serde_json::from_slice(journal.authority_receipt()).map_err(|error| {
            PersistenceFailure::decode_with_source("validate legacy authority receipt", did, error)
        })?;
    let required_text = |name: &str| {
        authority
            .get(name)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                PersistenceFailure::decode(
                    "validate legacy authority receipt",
                    did,
                    format!("account authority receipt {name} is absent"),
                )
            })
    };
    if required_text("did")? != did || required_text("keyIdentity")?.len() != 64 {
        return Err(PersistenceFailure::decode(
            "validate legacy authority receipt",
            did,
            "account authority receipt differs from account state",
        ));
    }
    neco_atproto_identity::did_key::parse_did_key(required_text("didKey")?).map_err(|err| {
        PersistenceFailure::decode_with_source("validate legacy authority receipt", did, err)
    })?;
    neco_atproto_core::Cid::new(required_text("documentRevision")?).map_err(|err| {
        PersistenceFailure::decode_with_source("validate legacy authority receipt", did, err)
    })?;
    neco_atproto_core::Cid::new(required_text("documentCid")?).map_err(|err| {
        PersistenceFailure::decode_with_source("validate legacy authority receipt", did, err)
    })?;
    if authority
        .get("accountObservationRevision")
        .and_then(Value::as_u64)
        != Some(availability.receipt().observation_revision())
        || authority.get("lifecycleRevision").and_then(Value::as_u64) != Some(lifecycle_revision)
    {
        return Err(PersistenceFailure::decode(
            "validate legacy authority receipt",
            did,
            "account authority receipt differs from account state",
        ));
    }

    let credentials_revoked = stored
        .get("credentialsRevoked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match journal.receipt().action() {
        AccountAction::Delete => {
            if !credentials_revoked {
                return Err(PersistenceFailure::inconsistent_journal(
                    "account deletion does not revoke credentials and sessions",
                ));
            }
        }
        _ if credentials_revoked => {
            return Err(PersistenceFailure::inconsistent_journal(
                "non-delete transition revokes credentials or sessions",
            ));
        }
        _ => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content_hash::cid_multibase;
    use crate::persistent_state::{new_event_generation_identity, DurableEvent};
    use crate::storage_ports::{TABLE_EVENTS, TABLE_HANDLE_INDEX};
    use neco_atproto_sync::{
        encode_account_event, verify_account_event, PdsEventAuthScope, PdsEventCoverage,
        PdsEventCursor, PdsEventIdentity, PdsEventNamespace, PdsEventProvenance,
        PdsSourceGeneration,
    };

    fn legacy_account_json(
        did: &str,
        handle: &str,
        availability: &AccountAvailability,
        lifecycle_revision: u64,
        indexed_at: Option<&str>,
        scheduled_delete_after: Option<&str>,
        credentials_revoked: Option<bool>,
    ) -> Vec<u8> {
        let mut obj = Map::new();
        obj.insert("did".to_owned(), Value::String(did.to_owned()));
        obj.insert("handle".to_owned(), Value::String(handle.to_owned()));
        obj.insert("passwordHash".to_owned(), Value::String("hash".to_owned()));
        obj.insert("hosted".to_owned(), Value::Bool(true));
        if let Some(indexed) = indexed_at {
            obj.insert("indexedAt".to_owned(), Value::String(indexed.to_owned()));
        }
        obj.insert(
            "availability".to_owned(),
            serde_json::to_value(availability).expect("encode availability"),
        );
        obj.insert(
            "lifecycle".to_owned(),
            Value::String(if availability.is_available() {
                "EmbeddedPdsActive".to_owned()
            } else {
                "EmbeddedPdsInactive".to_owned()
            }),
        );
        obj.insert(
            "lifecycleRevision".to_owned(),
            Value::Number(lifecycle_revision.into()),
        );
        if let Some(delete_after) = scheduled_delete_after {
            obj.insert(
                "scheduledDeleteAfter".to_owned(),
                Value::String(delete_after.to_owned()),
            );
        }
        if let Some(revoked) = credentials_revoked {
            obj.insert("credentialsRevoked".to_owned(), Value::Bool(revoked));
        }
        serde_json::to_vec(&Value::Object(obj)).expect("encode legacy account")
    }

    fn seed_account_event(store: &PdsStoreAdapter, did: &Did, seq: u64, sequenced_at: &str) {
        let gen_id = new_event_generation_identity(std::path::Path::new("memory"))
            .expect("generation identity");
        let payload = encode_account_event(seq, did, sequenced_at, true, None).expect("payload");
        let payload_cid = cid_multibase(neco_cid::Codec::Raw, &payload).expect("cid");
        let namespace = PdsEventNamespace::new(
            "did:web:localhost".to_owned(),
            "https://pds.test".to_owned(),
            "com.atproto.sync.subscribeRepos".to_owned(),
        )
        .expect("namespace");
        let provenance = PdsEventProvenance::new(
            gen_id.clone(),
            seq,
            payload_cid,
            "#account".to_owned(),
            seq.to_string(),
        )
        .expect("provenance");
        let identity = PdsEventIdentity::new(namespace.clone(), provenance);
        let generation = PdsSourceGeneration::new(
            "pds-source".to_owned(),
            gen_id.clone(),
            "obs-1".to_owned(),
            1,
        )
        .expect("generation");
        let cursor = PdsEventCursor::new(namespace, gen_id.clone(), seq).expect("cursor");
        let capability = "test-capability".to_owned();
        let auth_scope = PdsEventAuthScope::PublicSync {
            capability_identity: capability.clone(),
            declaration_revision: 1,
        };
        let coverage = PdsEventCoverage::new(
            "pds-source".to_owned(),
            gen_id,
            vec![did.as_str().to_owned()],
            vec!["#account".to_owned()],
            auth_scope.clone(),
            3600,
            1,
        )
        .expect("coverage");
        let (receipt, witness) =
            verify_account_event(&identity, did.as_str(), seq, &payload).expect("verify");
        let durable = DurableEvent::new_account(
            identity,
            generation,
            cursor,
            sequenced_at.to_owned(),
            seq.to_string(),
            payload,
            receipt,
            witness,
            coverage,
            auth_scope,
            capability,
        )
        .expect("durable event");
        let id = durable.identity().expect("id");
        let encoded = crate::event_codec::encode_event(&durable).expect("encode event");
        let persistent = store.persistent_clone().expect("persistent");
        persistent
            .metadata_write()
            .apply_batch(&[
                MetadataBatchOp::AppendEvent {
                    seq,
                    identity: id.clone(),
                    bytes: encoded,
                },
                MetadataBatchOp::PutEventIdentityIndex { identity: id, seq },
            ])
            .expect("seed event");
    }

    fn seed_transition_receipt(
        store: &PdsStoreAdapter,
        key: &str,
        availability: &AccountAvailability,
        revision: u64,
        transition_time: &str,
        action_json: Value,
    ) {
        let receipt_json = serde_json::json!({
            "request_identity": key,
            "actor_capability_identity": "admin-actor",
            "action": action_json,
            "previous_availability": availability,
            "previous_observation_revision": revision.saturating_sub(1),
            "result_observation_revision": revision,
            "transition_time": transition_time,
            "availability": availability,
        });
        let persistent = store.persistent_clone().expect("persistent");
        persistent
            .metadata_write()
            .put_kv(
                TABLE_ACCOUNT_TRANSITION_RECEIPTS,
                key,
                &serde_json::to_vec(&receipt_json).expect("encode receipt"),
            )
            .expect("put transition receipt");
    }

    #[test]
    fn migrate_legacy_accounts_converts_valid_accounts_and_rejects_unmappable_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = PdsStoreAdapter::open(dir.path()).expect("open adapter");

        let alice = Did::new("did:plc:alicelegacy00000000000000").expect("alice");
        let bob = Did::new("did:plc:boblegacy0000000000000000").expect("bob");
        let carol = Did::new("did:plc:carollegacy00000000000000").expect("carol");

        let alice_avail = AccountAvailability::from_wire(&alice, "https://pds.test", true, None, 1)
            .expect("alice avail");
        let bob_avail =
            AccountAvailability::from_wire(&bob, "https://pds.test", false, Some("takendown"), 2)
                .expect("bob avail");
        let carol_avail = AccountAvailability::from_wire(
            &carol,
            "https://pds.test",
            false,
            Some("deactivated"),
            2,
        )
        .expect("carol avail");

        let persistent = store.persistent_clone().expect("persistent");
        persistent
            .metadata_write()
            .apply_batch(&[
                MetadataBatchOp::Put {
                    table: TABLE_ACCOUNTS,
                    key: alice.as_str().to_owned(),
                    value: legacy_account_json(
                        alice.as_str(),
                        "alice.test",
                        &alice_avail,
                        1,
                        None,
                        None,
                        None,
                    ),
                },
                MetadataBatchOp::Put {
                    table: TABLE_HANDLE_INDEX,
                    key: "alice.test".to_owned(),
                    value: alice.as_str().as_bytes().to_vec(),
                },
                MetadataBatchOp::Put {
                    table: TABLE_ACCOUNTS,
                    key: bob.as_str().to_owned(),
                    value: legacy_account_json(
                        bob.as_str(),
                        "bob.test",
                        &bob_avail,
                        2,
                        Some("2026-06-01T00:00:00Z"),
                        None,
                        Some(false),
                    ),
                },
                MetadataBatchOp::Put {
                    table: TABLE_ACCOUNTS,
                    key: carol.as_str().to_owned(),
                    value: legacy_account_json(
                        carol.as_str(),
                        "carol.test",
                        &carol_avail,
                        2,
                        Some("2026-06-02T00:00:00Z"),
                        Some("2026-08-01T00:00:00Z"),
                        None,
                    ),
                },
            ])
            .expect("seed accounts");
        seed_account_event(&store, &alice, 1, "2026-05-01T00:00:00Z");
        seed_account_event(&store, &alice, 2, "2026-05-02T00:00:00Z");
        seed_transition_receipt(
            &store,
            "bob-td",
            &bob_avail,
            2,
            "2026-06-10T00:00:00Z",
            serde_json::json!({ "Takedown": { "reference": "td-ref-1" } }),
        );
        seed_transition_receipt(
            &store,
            "carol-deact",
            &carol_avail,
            2,
            "2026-06-11T00:00:00Z",
            serde_json::json!({ "Deactivate": { "delete_after": "2026-08-01T00:00:00Z" } }),
        );

        let report = migrate_legacy_accounts(&store).expect("migrate legacy accounts");
        assert_eq!(report.migrated_accounts, 3);

        let second = migrate_legacy_accounts(&store).expect("second migration");
        assert_eq!(second.migrated_accounts, 0);

        let alice_after: Value = serde_json::from_slice(
            &store
                .get_account_by_did(alice.as_str())
                .expect("get alice")
                .expect("alice bytes"),
        )
        .expect("alice json");
        assert_eq!(alice_after["indexedAt"], "2026-05-01T00:00:00Z");
        assert!(alice_after.get("availability").is_none());
        assert!(alice_after.get("lifecycle").is_none());
        assert!(alice_after.get("lifecycleRevision").is_none());

        let bob_decl: AccountDeclaration = serde_json::from_value(
            serde_json::from_slice::<Value>(
                &store
                    .get_account_by_did(bob.as_str())
                    .expect("get bob")
                    .expect("bob bytes"),
            )
            .expect("bob json")["stateDeclaration"]
                .clone(),
        )
        .expect("bob declaration");
        assert_eq!(bob_decl.takedown.as_deref(), Some("td-ref-1"));

        let carol_decl: AccountDeclaration = serde_json::from_value(
            serde_json::from_slice::<Value>(
                &store
                    .get_account_by_did(carol.as_str())
                    .expect("get carol")
                    .expect("carol bytes"),
            )
            .expect("carol json")["stateDeclaration"]
                .clone(),
        )
        .expect("carol declaration");
        assert_eq!(
            carol_decl.deactivation,
            Some(Deactivation {
                at: "2026-06-11T00:00:00Z".to_owned(),
                delete_after: Some("2026-08-01T00:00:00Z".to_owned()),
            })
        );
        let _ = TABLE_EVENTS;
    }

    #[test]
    fn migrate_legacy_accounts_collects_all_failed_dids_without_writing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = PdsStoreAdapter::open(dir.path()).expect("open adapter");

        let valid_did = Did::new("did:plc:validlegacy000000000000000").expect("valid");
        let desync_did = Did::new("did:plc:desynclegacy0000000000000").expect("desync");
        let missing_rev_did = Did::new("did:plc:norevlegacy00000000000000").expect("norev");
        let mismatched_revoked = Did::new("did:plc:revokedmismatch0000000000").expect("revoked");

        let valid_avail =
            AccountAvailability::from_wire(&valid_did, "https://pds.test", true, None, 1)
                .expect("valid avail");
        let valid_bytes = legacy_account_json(
            valid_did.as_str(),
            "valid.test",
            &valid_avail,
            1,
            Some("2026-06-01T00:00:00Z"),
            None,
            None,
        );
        let desync_avail = AccountAvailability::from_wire(
            &desync_did,
            "https://pds.test",
            false,
            Some("desynchronized"),
            1,
        )
        .expect("desync avail");
        let missing_rev_avail =
            AccountAvailability::from_wire(&missing_rev_did, "https://pds.test", true, None, 1)
                .expect("norev avail");
        let mut missing_rev_val: Value = serde_json::from_slice(&legacy_account_json(
            missing_rev_did.as_str(),
            "norev.test",
            &missing_rev_avail,
            1,
            Some("2026-06-01T00:00:00Z"),
            None,
            None,
        ))
        .expect("json");
        missing_rev_val
            .as_object_mut()
            .expect("obj")
            .remove("lifecycleRevision");
        let revoked_avail =
            AccountAvailability::from_wire(&mismatched_revoked, "https://pds.test", true, None, 1)
                .expect("revoked avail");

        let persistent = store.persistent_clone().expect("persistent");
        persistent
            .metadata_write()
            .apply_batch(&[
                MetadataBatchOp::Put {
                    table: TABLE_ACCOUNTS,
                    key: valid_did.as_str().to_owned(),
                    value: valid_bytes.clone(),
                },
                MetadataBatchOp::Put {
                    table: TABLE_ACCOUNTS,
                    key: desync_did.as_str().to_owned(),
                    value: legacy_account_json(
                        desync_did.as_str(),
                        "desync.test",
                        &desync_avail,
                        1,
                        Some("2026-06-01T00:00:00Z"),
                        None,
                        None,
                    ),
                },
                MetadataBatchOp::Put {
                    table: TABLE_ACCOUNTS,
                    key: missing_rev_did.as_str().to_owned(),
                    value: serde_json::to_vec(&missing_rev_val).expect("encode"),
                },
                MetadataBatchOp::Put {
                    table: TABLE_ACCOUNTS,
                    key: mismatched_revoked.as_str().to_owned(),
                    value: legacy_account_json(
                        mismatched_revoked.as_str(),
                        "revoked.test",
                        &revoked_avail,
                        1,
                        Some("2026-06-01T00:00:00Z"),
                        None,
                        Some(true),
                    ),
                },
            ])
            .expect("seed accounts");

        let err = migrate_legacy_accounts(&store).expect_err("must reject bad accounts");
        let msg = err.to_string();
        assert!(!msg.contains(valid_did.as_str()));
        assert!(msg.contains(desync_did.as_str()));
        assert!(msg.contains(missing_rev_did.as_str()));
        assert!(msg.contains(mismatched_revoked.as_str()));

        assert_eq!(
            store
                .get_account_by_did(valid_did.as_str())
                .expect("read valid")
                .as_deref(),
            Some(valid_bytes.as_slice())
        );
    }
}
