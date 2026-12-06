//! Account-related operations for `PdsCore`, called from the
//! `PdsContext` impl in `core.rs`.

use crate::content_hash::{cid_multibase, sha256_hex, ContentHashFailure};
use crate::core::PdsCore;
use neco_argon2::{argon2id_hash_encoded, argon2id_verify, Argon2Params};
use neco_atproto_core::{Did, Handle};
use neco_atproto_server_core::context::PdsContextError;
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::json::JsonValueExt;
use necoherence::exact_json::JsonValue;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KnownAccountStatus {
    Takendown,
    Suspended,
    Deleted,
    Deactivated,
    Desynchronized,
    Throttled,
}

impl KnownAccountStatus {
    fn from_wire(value: &str) -> Option<Self> {
        match value {
            "takendown" => Some(Self::Takendown),
            "suspended" => Some(Self::Suspended),
            "deleted" => Some(Self::Deleted),
            "deactivated" => Some(Self::Deactivated),
            "desynchronized" => Some(Self::Desynchronized),
            "throttled" => Some(Self::Throttled),
            _ => None,
        }
    }

    pub fn as_wire(&self) -> &'static str {
        match self {
            Self::Takendown => "takendown",
            Self::Suspended => "suspended",
            Self::Deleted => "deleted",
            Self::Deactivated => "deactivated",
            Self::Desynchronized => "desynchronized",
            Self::Throttled => "throttled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreservedAccountStatus {
    Known(KnownAccountStatus),
    Unknown(String),
}

impl PreservedAccountStatus {
    pub fn from_wire(value: &str) -> Result<Self, AccountAuthorizationFailure> {
        if value.is_empty() || value.len() > 128 || value.chars().any(char::is_control) {
            return Err(AccountAuthorizationFailure::InvalidStatus);
        }
        Ok(KnownAccountStatus::from_wire(value)
            .map(Self::Known)
            .unwrap_or_else(|| Self::Unknown(value.to_owned())))
    }

    pub fn as_wire(&self) -> &str {
        match self {
            Self::Known(value) => value.as_wire(),
            Self::Unknown(value) => value,
        }
    }

    fn validate_canonical(&self) -> Result<(), AccountAuthorizationFailure> {
        if Self::from_wire(self.as_wire())? != *self {
            return Err(AccountAuthorizationFailure::InvalidStatus);
        }
        Ok(())
    }

    fn identity_input(&self) -> String {
        match self {
            Self::Known(value) => format!("known\u{1f}{}", value.as_wire()),
            Self::Unknown(value) => format!("unknown\u{1f}{value}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountObservationReceipt {
    identity: String,
    did: String,
    endpoint: String,
    observation_revision: u64,
    availability_identity: String,
}

impl AccountObservationReceipt {
    pub fn new(
        did: &Did,
        endpoint: impl Into<String>,
        observation_revision: u64,
        active: bool,
        status: Option<&PreservedAccountStatus>,
    ) -> Result<Self, AccountAuthorizationFailure> {
        let endpoint = endpoint.into();
        if endpoint.is_empty() || observation_revision == 0 {
            return Err(AccountAuthorizationFailure::InvalidObservation);
        }
        let mut receipt = Self {
            identity: String::new(),
            did: did.as_str().to_owned(),
            endpoint,
            observation_revision,
            availability_identity: account_availability_identity(active, status)?,
        };
        receipt.identity = receipt.compute_identity()?;
        Ok(receipt)
    }

    fn validate(&self) -> Result<(), AccountAuthorizationFailure> {
        if Did::new(&self.did).is_err()
            || self.endpoint.is_empty()
            || self.observation_revision == 0
            || self.identity != self.compute_identity()?
        {
            return Err(AccountAuthorizationFailure::InvalidObservation);
        }
        Ok(())
    }

    fn validate_availability(
        &self,
        active: bool,
        status: Option<&PreservedAccountStatus>,
    ) -> Result<(), AccountAuthorizationFailure> {
        self.validate()?;
        if self.availability_identity != account_availability_identity(active, status)? {
            return Err(AccountAuthorizationFailure::InvalidObservation);
        }
        Ok(())
    }

    fn compute_identity(&self) -> Result<String, AccountAuthorizationFailure> {
        let bytes = format!(
            "account-observation-v2\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
            self.did, self.endpoint, self.observation_revision, self.availability_identity
        );
        sha256_hex(bytes.as_bytes()).map_err(AccountAuthorizationFailure::Hash)
    }

    pub fn identity(&self) -> &str {
        &self.identity
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn observation_revision(&self) -> u64 {
        self.observation_revision
    }
}

fn account_availability_identity(
    active: bool,
    status: Option<&PreservedAccountStatus>,
) -> Result<String, AccountAuthorizationFailure> {
    let status = status.map_or_else(
        || "absent".to_owned(),
        PreservedAccountStatus::identity_input,
    );
    let bytes = format!("account-availability-v2\u{1f}{active}\u{1f}{status}");
    sha256_hex(bytes.as_bytes()).map_err(AccountAuthorizationFailure::Hash)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountAvailability {
    Available {
        status: Option<PreservedAccountStatus>,
        receipt: AccountObservationReceipt,
    },
    Unavailable {
        status: Option<PreservedAccountStatus>,
        receipt: AccountObservationReceipt,
    },
}

impl AccountAvailability {
    pub fn from_wire(
        did: &Did,
        endpoint: impl Into<String>,
        active: bool,
        status: Option<&str>,
        observation_revision: u64,
    ) -> Result<Self, AccountAuthorizationFailure> {
        let status = status.map(PreservedAccountStatus::from_wire).transpose()?;
        let receipt = AccountObservationReceipt::new(
            did,
            endpoint,
            observation_revision,
            active,
            status.as_ref(),
        )?;
        Ok(if active {
            Self::Available { status, receipt }
        } else {
            Self::Unavailable { status, receipt }
        })
    }

    pub fn receipt(&self) -> &AccountObservationReceipt {
        match self {
            Self::Available { receipt, .. } | Self::Unavailable { receipt, .. } => receipt,
        }
    }

    pub fn status(&self) -> Option<&PreservedAccountStatus> {
        match self {
            Self::Available { status, .. } | Self::Unavailable { status, .. } => status.as_ref(),
        }
    }

    pub fn policy(&self) -> AccountStatusPolicy {
        match self.status() {
            None => AccountStatusPolicy::Normal,
            Some(PreservedAccountStatus::Unknown(_)) => AccountStatusPolicy::UnknownDeny,
            Some(PreservedAccountStatus::Known(
                KnownAccountStatus::Deactivated | KnownAccountStatus::Desynchronized,
            )) => AccountStatusPolicy::RepositoryRepair,
            Some(PreservedAccountStatus::Known(
                KnownAccountStatus::Takendown
                | KnownAccountStatus::Suspended
                | KnownAccountStatus::Deleted,
            )) => AccountStatusPolicy::Deny,
            Some(PreservedAccountStatus::Known(KnownAccountStatus::Throttled)) => {
                AccountStatusPolicy::RetryLater
            }
        }
    }

    pub fn validate(&self) -> Result<(), AccountAuthorizationFailure> {
        if let Some(status) = self.status() {
            status.validate_canonical()?;
        }
        self.receipt()
            .validate_availability(self.is_available(), self.status())?;
        Ok(())
    }

    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountStatusPolicy {
    Normal,
    RepositoryRepair,
    Deny,
    RetryLater,
    UnknownDeny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountOperation {
    RepositoryWrite,
    RepositoryImport,
    PublicSync,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountAuthorizationFailure {
    InvalidStatus,
    InvalidObservation,
    DidMismatch,
    EndpointMismatch,
    StaleObservation,
    OperationDenied,
    LifecycleInactive,
    EmailTokenInvalid,
    DeletionTokenExpired,
    Hash(ContentHashFailure),
    EventIdentity(neco_atproto_sync::PdsEventFailure),
}

impl core::fmt::Display for AccountAuthorizationFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for AccountAuthorizationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Hash(cause) => Some(cause),
            Self::EventIdentity(cause) => Some(cause),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailTokenRecord {
    pub did: String,
    pub token_identity: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub request_revision: u64,
    #[serde(default)]
    pub consumed: bool,
}

impl EmailTokenRecord {
    pub(crate) fn validate(&self) -> Result<(), AccountAuthorizationFailure> {
        if Did::new(&self.did).is_err()
            || self.token_identity.len() != 64
            || self.issued_at >= self.expires_at
            || self.request_revision == 0
        {
            return Err(AccountAuthorizationFailure::EmailTokenInvalid);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailTokenPurpose {
    AccountDeletion,
    PlcOperation,
}

pub trait EmailTokenDeliveryPort: Send + Sync {
    fn deliver(
        &self,
        purpose: EmailTokenPurpose,
        did: &Did,
        email: &str,
        token: &str,
        expires_at: u64,
    ) -> Result<(), String>;
}

fn permits(availability: &AccountAvailability, operation: AccountOperation) -> bool {
    matches!(
        (availability, availability.policy(), operation),
        (
            AccountAvailability::Available { .. },
            AccountStatusPolicy::Normal,
            AccountOperation::RepositoryWrite | AccountOperation::PublicSync,
        ) | (
            AccountAvailability::Unavailable { .. },
            AccountStatusPolicy::Normal | AccountStatusPolicy::RepositoryRepair,
            AccountOperation::RepositoryImport,
        )
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryWriteGrant {
    did: Did,
    observation_identity: String,
    observation_revision: u64,
    lifecycle_revision: u64,
    actor_capability_identity: String,
}

impl RepositoryWriteGrant {
    pub fn did(&self) -> &Did {
        &self.did
    }

    pub fn observation_identity(&self) -> &str {
        &self.observation_identity
    }

    pub fn observation_revision(&self) -> u64 {
        self.observation_revision
    }

    pub fn lifecycle_revision(&self) -> u64 {
        self.lifecycle_revision
    }

    pub fn actor_capability_identity(&self) -> &str {
        &self.actor_capability_identity
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportGrant {
    did: Did,
    observation_identity: String,
    observation_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicSyncGrant {
    did: Did,
    observation_identity: String,
    observation_revision: u64,
    lifecycle_revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountEventGrant {
    did: Did,
    previous_observation_identity: String,
    previous_observation_revision: u64,
    result_observation_identity: String,
    result_observation_revision: u64,
}

impl AccountEventGrant {
    pub fn identity(&self) -> Result<String, AccountAuthorizationFailure> {
        let bytes = format!(
            "account-event-grant-v1\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
            self.did.as_str(),
            self.previous_observation_identity,
            self.previous_observation_revision,
            self.result_observation_identity,
            self.result_observation_revision,
        );
        sha256_hex(bytes.as_bytes()).map_err(AccountAuthorizationFailure::Hash)
    }
}

pub fn authorize_account_event(
    previous: &AccountAvailability,
    result: &AccountAvailability,
) -> Result<AccountEventGrant, AccountAuthorizationFailure> {
    previous.validate()?;
    result.validate()?;
    let previous_receipt = previous.receipt();
    let result_receipt = result.receipt();
    if previous_receipt.did() != result_receipt.did() {
        return Err(AccountAuthorizationFailure::DidMismatch);
    }
    if previous_receipt.endpoint() != result_receipt.endpoint() {
        return Err(AccountAuthorizationFailure::EndpointMismatch);
    }
    if previous_receipt.observation_revision().checked_add(1)
        != Some(result_receipt.observation_revision())
    {
        return Err(AccountAuthorizationFailure::StaleObservation);
    }
    Ok(AccountEventGrant {
        did: Did::new(previous_receipt.did())
            .map_err(|_| AccountAuthorizationFailure::InvalidObservation)?,
        previous_observation_identity: previous_receipt.identity().to_owned(),
        previous_observation_revision: previous_receipt.observation_revision(),
        result_observation_identity: result_receipt.identity().to_owned(),
        result_observation_revision: result_receipt.observation_revision(),
    })
}

impl PublicSyncGrant {
    pub fn did(&self) -> &Did {
        &self.did
    }

    pub fn observation_identity(&self) -> &str {
        &self.observation_identity
    }

    pub fn observation_revision(&self) -> u64 {
        self.observation_revision
    }

    pub fn identity(&self) -> Result<String, AccountAuthorizationFailure> {
        let bytes = format!(
            "public-sync-grant-v2\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
            self.did.as_str(),
            self.observation_identity,
            self.observation_revision,
            self.lifecycle_revision,
        );
        sha256_hex(bytes.as_bytes()).map_err(AccountAuthorizationFailure::Hash)
    }
}

pub fn authorize_repository_write(
    did: &Did,
    hosted: bool,
    availability: &AccountAvailability,
    lifecycle_active: bool,
    lifecycle_revision: u64,
    actor_capability_identity: &str,
) -> Result<RepositoryWriteGrant, AccountAuthorizationFailure> {
    availability.validate()?;
    if availability.receipt().did() != did.as_str() {
        return Err(AccountAuthorizationFailure::DidMismatch);
    }
    if !hosted || !permits(availability, AccountOperation::RepositoryWrite) {
        return Err(AccountAuthorizationFailure::OperationDenied);
    }
    if !lifecycle_active || lifecycle_revision == 0 {
        return Err(AccountAuthorizationFailure::LifecycleInactive);
    }
    if actor_capability_identity.is_empty() {
        return Err(AccountAuthorizationFailure::InvalidObservation);
    }
    Ok(RepositoryWriteGrant {
        did: did.clone(),
        observation_identity: availability.receipt().identity().to_owned(),
        observation_revision: availability.receipt().observation_revision(),
        lifecycle_revision,
        actor_capability_identity: actor_capability_identity.to_owned(),
    })
}

pub fn consume_repository_write_grant(
    did: &Did,
    hosted: bool,
    availability: &AccountAvailability,
    lifecycle_active: bool,
    lifecycle_revision: u64,
    actor_capability_identity: &str,
    grant: &RepositoryWriteGrant,
) -> Result<(), AccountAuthorizationFailure> {
    let current = authorize_repository_write(
        did,
        hosted,
        availability,
        lifecycle_active,
        lifecycle_revision,
        actor_capability_identity,
    )?;
    if &current != grant {
        return Err(AccountAuthorizationFailure::StaleObservation);
    }
    Ok(())
}

pub fn authorize_repository_import(
    availability: &AccountAvailability,
    expected_did: &Did,
) -> Result<ImportGrant, AccountAuthorizationFailure> {
    availability.validate()?;
    if availability.receipt().did() != expected_did.as_str() {
        return Err(AccountAuthorizationFailure::DidMismatch);
    }
    if !permits(availability, AccountOperation::RepositoryImport) {
        return Err(AccountAuthorizationFailure::OperationDenied);
    }
    Ok(ImportGrant {
        did: expected_did.clone(),
        observation_identity: availability.receipt().identity().to_owned(),
        observation_revision: availability.receipt().observation_revision(),
    })
}

pub fn authorize_public_sync(
    did: &Did,
    availability: &AccountAvailability,
    lifecycle_active: bool,
    lifecycle_revision: u64,
) -> Result<PublicSyncGrant, AccountAuthorizationFailure> {
    availability.validate()?;
    if availability.receipt().did() != did.as_str() {
        return Err(AccountAuthorizationFailure::DidMismatch);
    }
    if !permits(availability, AccountOperation::PublicSync) {
        return Err(AccountAuthorizationFailure::OperationDenied);
    }
    if !lifecycle_active || lifecycle_revision == 0 {
        return Err(AccountAuthorizationFailure::LifecycleInactive);
    }
    Ok(PublicSyncGrant {
        did: did.clone(),
        observation_identity: availability.receipt().identity().to_owned(),
        observation_revision: availability.receipt().observation_revision(),
        lifecycle_revision,
    })
}

pub fn consume_public_sync_grant(
    did: &Did,
    availability: &AccountAvailability,
    lifecycle_active: bool,
    lifecycle_revision: u64,
    grant: &PublicSyncGrant,
) -> Result<(), AccountAuthorizationFailure> {
    let current = authorize_public_sync(did, availability, lifecycle_active, lifecycle_revision)?;
    if &current != grant {
        return Err(AccountAuthorizationFailure::StaleObservation);
    }
    Ok(())
}

pub(crate) fn authorize_persistent_public_sync(
    core: &PdsCore,
    did: &Did,
) -> Result<PublicSyncGrant, PdsContextError> {
    let bytes = core
        .store
        .get_account_by_did(did.as_str())
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account loading failed").with_source(error),
            )
        })?
        .ok_or(PdsContextError::NotFound)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("account JSON decoding failed").with_source(error),
        )
    })?;
    let availability: AccountAvailability =
        serde_json::from_value(value.get("availability").cloned().ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new("availability is absent"))
        })?)
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account availability decoding failed").with_source(error),
            )
        })?;
    let lifecycle_active =
        value.get("lifecycle").and_then(serde_json::Value::as_str) == Some("EmbeddedPdsActive");
    let lifecycle_revision = value
        .get("lifecycleRevision")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let grant = authorize_public_sync(did, &availability, lifecycle_active, lifecycle_revision)
        .map_err(|_| PdsContextError::Forbidden)?;
    consume_public_sync_grant(
        did,
        &availability,
        lifecycle_active,
        lifecycle_revision,
        &grant,
    )
    .map_err(|_| PdsContextError::Forbidden)?;
    Ok(grant)
}

pub(crate) fn consume_persistent_public_sync(
    core: &PdsCore,
    did: &Did,
    grant: &PublicSyncGrant,
) -> Result<(), PdsContextError> {
    let current = authorize_persistent_public_sync(core, did)?;
    if &current != grant {
        return Err(PdsContextError::Forbidden);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountTransitionAction {
    Activate,
    Deactivate {
        delete_after: Option<String>,
    },
    Suspend,
    Takedown,
    Delete {
        deletion_token_identity: String,
    },
    ExternalObservation {
        active: bool,
        status: Option<PreservedAccountStatus>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTransitionReceipt {
    request_identity: String,
    actor_capability_identity: String,
    action: AccountTransitionAction,
    previous_availability: AccountAvailability,
    previous_observation_revision: u64,
    result_observation_revision: u64,
    transition_time: String,
    availability: AccountAvailability,
    #[serde(default)]
    publication: Option<AccountTransitionPublication>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AccountTransitionPublication {
    account_bytes: Vec<u8>,
    account_bytes_cid: String,
    authority_receipt: Vec<u8>,
    authority_receipt_cid: String,
    event_identity: String,
    payload_cid: String,
    proof_identity: String,
    cursor: u64,
    account_event_capability_identity: String,
    revoked_sessions: std::collections::BTreeMap<String, Vec<u8>>,
    revoked_session_inventory_identity: String,
}

impl AccountTransitionReceipt {
    pub fn request_identity(&self) -> &str {
        &self.request_identity
    }

    pub fn availability(&self) -> &AccountAvailability {
        &self.availability
    }

    pub(crate) fn actor_capability_identity(&self) -> &str {
        &self.actor_capability_identity
    }

    pub(crate) fn previous_availability(&self) -> &AccountAvailability {
        &self.previous_availability
    }

    pub(crate) fn result_observation_revision(&self) -> u64 {
        self.result_observation_revision
    }

    pub(crate) fn transition_time(&self) -> &str {
        &self.transition_time
    }

    pub(crate) fn action(&self) -> &AccountTransitionAction {
        &self.action
    }

    pub(crate) fn deletion_token_identity(&self) -> Option<&str> {
        match &self.action {
            AccountTransitionAction::Delete {
                deletion_token_identity,
            } => Some(deletion_token_identity),
            _ => None,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), AccountAuthorizationFailure> {
        self.validate_transition()?;
        let publication = self
            .publication
            .as_ref()
            .ok_or(AccountAuthorizationFailure::InvalidObservation)?;
        if publication.account_bytes.is_empty()
            || publication.authority_receipt.is_empty()
            || publication.event_identity.is_empty()
            || publication.proof_identity.is_empty()
            || publication.cursor == 0
            || publication.account_event_capability_identity.is_empty()
            || publication.revoked_session_inventory_identity
                != session_inventory_identity(&publication.revoked_sessions)
                    .map_err(AccountAuthorizationFailure::Hash)?
            || publication.account_bytes_cid
                != cid_multibase(neco_cid::Codec::Raw, &publication.account_bytes)
                    .map_err(AccountAuthorizationFailure::Hash)?
            || publication.authority_receipt_cid
                != cid_multibase(neco_cid::Codec::Raw, &publication.authority_receipt)
                    .map_err(AccountAuthorizationFailure::Hash)?
        {
            return Err(AccountAuthorizationFailure::InvalidObservation);
        }
        let account: serde_json::Value = serde_json::from_slice(&publication.account_bytes)
            .map_err(|_| AccountAuthorizationFailure::InvalidObservation)?;
        let stored_availability: AccountAvailability = serde_json::from_value(
            account
                .get("availability")
                .cloned()
                .ok_or(AccountAuthorizationFailure::InvalidObservation)?,
        )
        .map_err(|_| AccountAuthorizationFailure::InvalidObservation)?;
        let authority: serde_json::Value =
            serde_json::from_slice(&publication.authority_receipt)
                .map_err(|_| AccountAuthorizationFailure::InvalidObservation)?;
        if stored_availability != self.availability
            || account.get("did").and_then(serde_json::Value::as_str)
                != Some(self.availability.receipt().did())
            || authority
                .get("accountObservationRevision")
                .and_then(serde_json::Value::as_u64)
                != Some(self.result_observation_revision)
            || authority.get("did").and_then(serde_json::Value::as_str)
                != Some(self.availability.receipt().did())
        {
            return Err(AccountAuthorizationFailure::InvalidObservation);
        }
        Ok(())
    }

    fn validate_transition(&self) -> Result<(), AccountAuthorizationFailure> {
        self.previous_availability.validate()?;
        self.availability.validate()?;
        if self.actor_capability_identity.is_empty()
            || !is_canonical_transition_time(&self.transition_time)
            || self.previous_observation_revision
                != self.previous_availability.receipt().observation_revision()
            || self.result_observation_revision
                != self.availability.receipt().observation_revision()
            || self.previous_observation_revision.checked_add(1)
                != Some(self.result_observation_revision)
            || self.previous_availability.receipt().did() != self.availability.receipt().did()
        {
            return Err(AccountAuthorizationFailure::InvalidObservation);
        }
        let expected = reduce_account_transition(
            &self.previous_availability,
            self.action.clone(),
            &self.actor_capability_identity,
            &self.transition_time,
        )?;
        if &expected != self {
            let mut expected = expected;
            expected.publication = self.publication.clone();
            if &expected == self {
                return Ok(());
            }
            return Err(AccountAuthorizationFailure::InvalidObservation);
        }
        Ok(())
    }

    pub(crate) fn bind_publication(
        &mut self,
        account_bytes: Vec<u8>,
        authority_receipt: Vec<u8>,
        event: &crate::persistent_state::DurableEvent,
        account_event_capability_identity: String,
        revoked_sessions: std::collections::BTreeMap<String, Vec<u8>>,
    ) -> Result<(), AccountAuthorizationFailure> {
        if self.publication.is_some() {
            return Err(AccountAuthorizationFailure::InvalidObservation);
        }
        self.publication = Some(AccountTransitionPublication {
            account_bytes_cid: cid_multibase(neco_cid::Codec::Raw, &account_bytes)
                .map_err(AccountAuthorizationFailure::Hash)?,
            authority_receipt_cid: cid_multibase(neco_cid::Codec::Raw, &authority_receipt)
                .map_err(AccountAuthorizationFailure::Hash)?,
            account_bytes,
            authority_receipt,
            event_identity: event
                .identity()
                .map_err(AccountAuthorizationFailure::EventIdentity)?,
            payload_cid: event.payload_cid().to_owned(),
            proof_identity: event.proof_identity().to_owned(),
            cursor: event.cursor(),
            account_event_capability_identity,
            revoked_session_inventory_identity: session_inventory_identity(&revoked_sessions)
                .map_err(AccountAuthorizationFailure::Hash)?,
            revoked_sessions,
        });
        self.validate()
    }

    pub(crate) fn verify_publication(
        &self,
        event: &crate::persistent_state::DurableEvent,
    ) -> Result<(), AccountAuthorizationFailure> {
        self.validate()?;
        let publication = self
            .publication
            .as_ref()
            .ok_or(AccountAuthorizationFailure::InvalidObservation)?;
        let event_grant = authorize_account_event(&self.previous_availability, &self.availability)?;
        let did = Did::new(self.availability.receipt().did())
            .map_err(|_| AccountAuthorizationFailure::InvalidObservation)?;
        let expected_payload = neco_atproto_sync::encode_account_event(
            publication.cursor,
            &did,
            event.sequenced_at(),
            self.availability.is_available(),
            self.availability
                .status()
                .map(PreservedAccountStatus::as_wire),
        )
        .map_err(|_| AccountAuthorizationFailure::InvalidObservation)?;
        let event_identity = event
            .identity()
            .map_err(AccountAuthorizationFailure::EventIdentity)?;
        let event_grant_identity = event_grant.identity()?;
        if publication.event_identity != event_identity
            || publication.payload_cid != event.payload_cid()
            || publication.proof_identity != event.proof_identity()
            || publication.cursor != event.cursor()
            || publication.account_event_capability_identity != event_grant_identity
            || event.capability_identity() != event_grant_identity
            || event.payload() != expected_payload
        {
            return Err(AccountAuthorizationFailure::InvalidObservation);
        }
        Ok(())
    }

    pub(crate) fn publication_account_bytes(&self) -> Option<&[u8]> {
        self.publication
            .as_ref()
            .map(|publication| publication.account_bytes.as_slice())
    }

    pub(crate) fn publication_authority_receipt(&self) -> Option<&[u8]> {
        self.publication
            .as_ref()
            .map(|publication| publication.authority_receipt.as_slice())
    }

    pub(crate) fn publication_event_identity(&self) -> Option<&str> {
        self.publication
            .as_ref()
            .map(|publication| publication.event_identity.as_str())
    }

    pub(crate) fn revoked_sessions(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.publication.iter().flat_map(|publication| {
            publication
                .revoked_sessions
                .iter()
                .map(|(key, bytes)| (key.as_str(), bytes.as_slice()))
        })
    }
}

pub(crate) fn session_inventory_identity(
    sessions: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<String, ContentHashFailure> {
    let mut inputs = vec!["account-session-inventory-v1".to_owned()];
    for (key, bytes) in sessions {
        let bytes_cid = cid_multibase(neco_cid::Codec::Raw, bytes)?;
        inputs.push(format!("{key}\u{1f}{bytes_cid}"));
    }
    sha256_hex(inputs.join("\u{1e}").as_bytes())
}

pub(crate) fn authorize_standard_account_transition(
    _account: &serde_json::Value,
    _action: &AccountTransitionAction,
) -> Result<(), AccountAuthorizationFailure> {
    Ok(())
}

pub fn reduce_account_transition(
    current: &AccountAvailability,
    action: AccountTransitionAction,
    actor_capability_identity: &str,
    transition_time: &str,
) -> Result<AccountTransitionReceipt, AccountAuthorizationFailure> {
    current.validate()?;
    if actor_capability_identity.is_empty() || !is_canonical_transition_time(transition_time) {
        return Err(AccountAuthorizationFailure::InvalidObservation);
    }
    let allowed = matches!(
        (current, current.policy(), &action),
        (
            AccountAvailability::Available { .. },
            AccountStatusPolicy::Normal,
            &AccountTransitionAction::Deactivate { .. }
                | &AccountTransitionAction::Suspend
                | &AccountTransitionAction::Takedown
                | &AccountTransitionAction::Delete { .. }
        ) | (
            AccountAvailability::Unavailable {
                status: Some(PreservedAccountStatus::Known(
                    KnownAccountStatus::Deactivated
                        | KnownAccountStatus::Suspended
                        | KnownAccountStatus::Takendown
                )),
                ..
            },
            AccountStatusPolicy::RepositoryRepair | AccountStatusPolicy::Deny,
            &AccountTransitionAction::Activate
        ) | (
            AccountAvailability::Unavailable { .. },
            _,
            &AccountTransitionAction::Delete { .. }
        ) | (_, _, AccountTransitionAction::ExternalObservation { .. })
    );
    if !allowed {
        return Err(AccountAuthorizationFailure::OperationDenied);
    }
    let receipt = current.receipt();
    let did =
        Did::new(receipt.did()).map_err(|_| AccountAuthorizationFailure::InvalidObservation)?;
    let next_revision = receipt
        .observation_revision()
        .checked_add(1)
        .ok_or(AccountAuthorizationFailure::InvalidObservation)?;
    let (active, status) = match &action {
        AccountTransitionAction::Activate => (true, None),
        AccountTransitionAction::Deactivate { .. } => (false, Some("deactivated")),
        AccountTransitionAction::Suspend => (false, Some("suspended")),
        AccountTransitionAction::Takedown => (false, Some("takendown")),
        AccountTransitionAction::Delete { .. } => (false, Some("deleted")),
        AccountTransitionAction::ExternalObservation { active, status } => (
            *active,
            status.as_ref().map(PreservedAccountStatus::as_wire),
        ),
    };
    let availability =
        AccountAvailability::from_wire(&did, receipt.endpoint(), active, status, next_revision)?;
    let request_bytes = format!(
        "account-transition-v2\u{1f}{}\u{1f}{action:?}\u{1f}{}\u{1f}{}\u{1f}{}",
        receipt.identity(),
        actor_capability_identity,
        receipt.observation_revision(),
        transition_time,
    );
    Ok(AccountTransitionReceipt {
        request_identity: sha256_hex(request_bytes.as_bytes())
            .map_err(AccountAuthorizationFailure::Hash)?,
        actor_capability_identity: actor_capability_identity.to_owned(),
        action,
        previous_availability: current.clone(),
        previous_observation_revision: receipt.observation_revision(),
        result_observation_revision: next_revision,
        transition_time: transition_time.to_owned(),
        availability,
        publication: None,
    })
}

fn is_canonical_transition_time(value: &str) -> bool {
    value.len() == 20 && value.ends_with('Z') && neco_atproto_core::Datetime::new(value).is_ok()
}

pub fn canonical_account_event(
    did: &Did,
    availability: &AccountAvailability,
) -> Result<Vec<u8>, AccountAuthorizationFailure> {
    availability.validate()?;
    if availability.receipt().did() != did.as_str() {
        return Err(AccountAuthorizationFailure::DidMismatch);
    }
    let mut map = serde_json::Map::new();
    map.insert(
        "$type".to_owned(),
        serde_json::Value::String("com.atproto.sync.subscribeRepos#account".to_owned()),
    );
    map.insert("did".to_owned(), did.as_str().into());
    map.insert("active".to_owned(), availability.is_available().into());
    map.insert(
        "observationRevision".to_owned(),
        availability.receipt().observation_revision().into(),
    );
    if let Some(status) = availability.status() {
        map.insert("status".to_owned(), status.as_wire().into());
    }
    serde_json::to_vec(&serde_json::Value::Object(map))
        .map_err(|_| AccountAuthorizationFailure::InvalidObservation)
}

pub(crate) fn transition_persistent_account(
    core: &mut PdsCore,
    did: &Did,
    action: AccountTransitionAction,
    actor_capability_identity: &str,
    observed_at: &str,
) -> Result<JsonValue, PdsContextError> {
    use neco_atproto_sync::{
        encode_account_event, verify_account_event, PdsEventAuthScope, PdsEventCoverage,
        PdsEventCursor, PdsEventIdentity, PdsEventNamespace, PdsEventProvenance,
        PdsSourceGeneration,
    };

    let account_bytes = core
        .store
        .get_account_by_did(did.as_str())
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account loading failed").with_source(error),
            )
        })?
        .ok_or(PdsContextError::NotFound)?;
    let mut value: serde_json::Value = serde_json::from_slice(&account_bytes).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("account JSON decoding failed").with_source(error),
        )
    })?;
    let current: AccountAvailability =
        serde_json::from_value(value.get("availability").cloned().ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new("availability is absent"))
        })?)
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account availability decoding failed").with_source(error),
            )
        })?;
    authorize_standard_account_transition(&value, &action)
        .map_err(|_| PdsContextError::Forbidden)?;
    {
        let persistent = core.repository_store.persistent().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository state lock failed").with_source(error),
            )
        })?;
        let receipts = persistent
            .all_account_transition_receipts()
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("account transition receipts loading failed")
                        .with_source(error),
                )
            })?;
        if let Some(previous) = receipts.values().find(|receipt| {
            receipt.previous_availability().receipt().did() == did.as_str()
                && receipt.action() == &action
                && receipt.actor_capability_identity() == actor_capability_identity
                && receipt.transition_time() == observed_at
        }) {
            previous
                .validate()
                .map_err(|_| PdsContextError::Forbidden)?;
            if previous.availability() != &current {
                return Err(PdsContextError::Forbidden);
            }
            let activation_receipt = persistent
                .get_activation_event_receipt(previous.request_identity())
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new("activation event receipt loading failed")
                            .with_source(error),
                    )
                })?;
            return Ok(account_transition_output(
                did,
                &current,
                activation_receipt.as_ref(),
            ));
        }
    }
    let already_applied = matches!(
        (&action, &current),
        (
            &AccountTransitionAction::Activate,
            AccountAvailability::Available { status: None, .. },
        ) | (
            &AccountTransitionAction::Deactivate { .. },
            AccountAvailability::Unavailable {
                status: Some(PreservedAccountStatus::Known(
                    KnownAccountStatus::Deactivated
                )),
                ..
            },
        ) | (
            &AccountTransitionAction::Suspend,
            AccountAvailability::Unavailable {
                status: Some(PreservedAccountStatus::Known(KnownAccountStatus::Suspended)),
                ..
            },
        ) | (
            &AccountTransitionAction::Takedown,
            AccountAvailability::Unavailable {
                status: Some(PreservedAccountStatus::Known(KnownAccountStatus::Takendown)),
                ..
            },
        ) | (
            &AccountTransitionAction::Delete { .. },
            AccountAvailability::Unavailable {
                status: Some(PreservedAccountStatus::Known(KnownAccountStatus::Deleted)),
                ..
            },
        )
    );
    if already_applied {
        return Err(PdsContextError::Forbidden);
    }
    let transition = reduce_account_transition(
        &current,
        action.clone(),
        actor_capability_identity,
        observed_at,
    )
    .map_err(|_| PdsContextError::Forbidden)?;
    let next = transition.availability();
    let account_event_capability_identity = authorize_account_event(&current, next)
        .map_err(|_| PdsContextError::Forbidden)?
        .identity()
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account event grant identity failed").with_source(error),
            )
        })?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| PdsContextError::Internal(ServerFailure::new("account is not an object")))?;
    object.insert(
        "availability".to_owned(),
        serde_json::to_value(next).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account availability encoding failed").with_source(error),
            )
        })?,
    );
    match &action {
        AccountTransitionAction::Activate => {
            object.remove("scheduledDeleteAfter");
        }
        AccountTransitionAction::Deactivate { delete_after } => {
            if let Some(delete_after) = delete_after {
                object.insert(
                    "scheduledDeleteAfter".to_owned(),
                    serde_json::Value::String(delete_after.clone()),
                );
            } else {
                object.remove("scheduledDeleteAfter");
            }
        }
        AccountTransitionAction::Delete { .. } => {
            object.insert(
                "credentialsRevoked".to_owned(),
                serde_json::Value::Bool(true),
            );
            object.remove("scheduledDeleteAfter");
        }
        _ => {}
    }
    let lifecycle_revision = object
        .get("lifecycleRevision")
        .and_then(serde_json::Value::as_u64)
        .and_then(|revision| revision.checked_add(1))
        .ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new("lifecycle revision is invalid"))
        })?;
    object.insert(
        "lifecycle".to_owned(),
        serde_json::Value::String(
            if matches!(&action, AccountTransitionAction::Activate) {
                "EmbeddedPdsActive"
            } else {
                "EmbeddedPdsInactive"
            }
            .to_owned(),
        ),
    );
    object.insert("lifecycleRevision".to_owned(), lifecycle_revision.into());
    let next_account_bytes = serde_json::to_vec(&value).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("account JSON encoding failed").with_source(error),
        )
    })?;

    let mut repository_store = core.repository_store.clone();
    let persistent = repository_store.persistent().map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("repository state lock failed").with_source(error),
        )
    })?;
    let sequence = persistent.last_event_seq().map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("event sequence reading failed").with_source(error),
        )
    })? + 1;
    let account_sequence = if matches!(&action, AccountTransitionAction::Activate) {
        sequence + 1
    } else {
        sequence
    };
    let sequenced_at = neco_atproto_sync::producer::sequence_time().map_err(|cause| {
        PdsContextError::Internal(
            ServerFailure::new("event sequencing clock failed").with_source(cause),
        )
    })?;
    let saved_receipt = persistent
        .get_did_document_receipt(did.as_str())
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("authority receipt loading failed").with_source(error),
            )
        })?
        .ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new("authority receipt is absent"))
        })?;
    let generation_identity = persistent.event_generation_identity().map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("event generation reading failed").with_source(error),
        )
    })?;
    drop(persistent);
    let mut authority: serde_json::Value =
        serde_json::from_slice(&saved_receipt).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("authority receipt JSON decoding failed").with_source(error),
            )
        })?;
    let document_revision = authority
        .get("documentRevision")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new("DID document revision is absent"))
        })?
        .to_owned();
    let authority_object = authority.as_object_mut().ok_or_else(|| {
        PdsContextError::Internal(ServerFailure::new("authority receipt is invalid"))
    })?;
    authority_object.insert(
        "accountObservationRevision".to_owned(),
        next.receipt().observation_revision().into(),
    );
    authority_object.insert("lifecycleRevision".to_owned(), lifecycle_revision.into());
    let authority_receipt = serde_json::to_vec(&authority).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("authority receipt JSON encoding failed").with_source(error),
        )
    })?;

    let payload = encode_account_event(
        account_sequence,
        did,
        &sequenced_at,
        next.is_available(),
        next.status().map(PreservedAccountStatus::as_wire),
    )
    .map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("account event encoding failed").with_source(error),
        )
    })?;
    let payload_cid = cid_multibase(neco_cid::Codec::Raw, &payload).map_err(
        crate::content_hash::internal("account event CID computation failed"),
    )?;
    let source_identity = format!("{}|{}", core.server_did.as_str(), core.pds_endpoint);
    let namespace = PdsEventNamespace::new(
        core.server_did.as_str().to_owned(),
        core.pds_endpoint.clone(),
        "com.atproto.sync.subscribeRepos".to_owned(),
    )
    .map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("account event source identity is invalid").with_source(error),
        )
    })?;
    let provenance = PdsEventProvenance::new(
        generation_identity.clone(),
        account_sequence,
        payload_cid,
        "#account".to_owned(),
        next.receipt().observation_revision().to_string(),
    )
    .map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("account event identity is invalid").with_source(error),
        )
    })?;
    let identity = PdsEventIdentity::new(namespace.clone(), provenance);
    let generation = PdsSourceGeneration::new(
        source_identity.clone(),
        generation_identity.clone(),
        "persistent-store-open-v1".to_owned(),
        1,
    )
    .map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("event generation is invalid").with_source(error),
        )
    })?;
    let cursor = PdsEventCursor::new(
        namespace.clone(),
        generation_identity.clone(),
        account_sequence,
    )
    .map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("account event cursor is invalid").with_source(error),
        )
    })?;
    let auth_scope = PdsEventAuthScope::PublicSync {
        capability_identity: account_event_capability_identity.clone(),
        declaration_revision: 1,
    };
    let coverage = PdsEventCoverage::new(
        source_identity.clone(),
        generation_identity.clone(),
        vec![did.as_str().to_owned()],
        vec!["#account".to_owned()],
        auth_scope.clone(),
        1024,
        account_sequence,
    )
    .map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("account event coverage is invalid").with_source(error),
        )
    })?;
    let (account_receipt, witness) = verify_account_event(
        &identity,
        did.as_str(),
        next.receipt().observation_revision(),
        &payload,
    )
    .map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("account event verification failed").with_source(error),
        )
    })?;
    let account_event = crate::persistent_state::DurableEvent::new_account(
        identity,
        generation.clone(),
        cursor,
        sequenced_at.clone(),
        next.receipt().observation_revision().to_string(),
        payload.clone(),
        account_receipt,
        witness,
        coverage,
        auth_scope.clone(),
        account_event_capability_identity,
    )
    .map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("durable account event is invalid").with_source(error),
        )
    })?;
    let mut events = vec![account_event];
    if matches!(&action, AccountTransitionAction::Activate) {
        let public_sync_identity = authorize_public_sync(did, next, true, lifecycle_revision)
            .map_err(|_| PdsContextError::Forbidden)?
            .identity()
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("public sync grant identity failed").with_source(error),
                )
            })?;
        let public_sync_auth_scope = PdsEventAuthScope::PublicSync {
            capability_identity: public_sync_identity.clone(),
            declaration_revision: 1,
        };
        let account_handle = core
            .load_account(did.as_str())?
            .map(|account| account.handle);
        let identity_payload = neco_atproto_sync::encode_identity_event(
            sequence,
            did,
            &sequenced_at,
            account_handle.as_ref(),
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("identity event encoding failed").with_source(error),
            )
        })?;
        let identity_payload_cid = cid_multibase(neco_cid::Codec::Raw, &identity_payload).map_err(
            crate::content_hash::internal("identity event CID computation failed"),
        )?;
        let identity_provenance = PdsEventProvenance::new(
            generation_identity.clone(),
            sequence,
            identity_payload_cid,
            "#identity".to_owned(),
            document_revision.clone(),
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("identity event identity is invalid").with_source(error),
            )
        })?;
        let identity_identity = PdsEventIdentity::new(namespace.clone(), identity_provenance);
        let identity_cursor =
            PdsEventCursor::new(namespace.clone(), generation_identity.clone(), sequence).map_err(
                |error| {
                    PdsContextError::Internal(
                        ServerFailure::new("identity event cursor is invalid").with_source(error),
                    )
                },
            )?;
        let identity_coverage = PdsEventCoverage::new(
            source_identity.clone(),
            generation_identity.clone(),
            vec![did.as_str().to_owned()],
            vec!["#identity".to_owned()],
            public_sync_auth_scope.clone(),
            1024,
            sequence,
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("identity event coverage is invalid").with_source(error),
            )
        })?;
        let (identity_receipt, identity_witness) = neco_atproto_sync::verify_identity_event(
            &identity_identity,
            did.as_str(),
            &document_revision,
            &identity_payload,
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("identity event verification failed").with_source(error),
            )
        })?;
        let identity_event = crate::persistent_state::DurableEvent::new_identity(
            identity_identity,
            generation.clone(),
            identity_cursor,
            sequenced_at.clone(),
            document_revision,
            identity_payload,
            identity_receipt,
            identity_witness,
            identity_coverage,
            public_sync_auth_scope.clone(),
            public_sync_identity.clone(),
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("durable identity event is invalid").with_source(error),
            )
        })?;

        let commit_sequence = account_sequence + 1;
        let entry = core.repo(did).ok_or_else(|| {
            PdsContextError::Unavailable(ServerFailure::new("activation repository is absent"))
        })?;
        let manager = entry.state.commit_manager();
        let (commit_cid, commit) = manager.head().ok_or_else(|| {
            PdsContextError::Unavailable(ServerFailure::new("activation repository head is absent"))
        })?;
        let commit_payload =
            neco_atproto_repo::build_diff_car(manager.store(), commit.prev(), commit_cid).map_err(
                |error| {
                    PdsContextError::Internal(
                        ServerFailure::new("activation event construction failed")
                            .with_source(error),
                    )
                },
            )?;
        let commit_payload_cid = cid_multibase(neco_cid::Codec::Raw, &commit_payload).map_err(
            crate::content_hash::internal("commit event CID computation failed"),
        )?;
        let commit_provenance = PdsEventProvenance::new(
            generation_identity.clone(),
            commit_sequence,
            commit_payload_cid,
            "#commit".to_owned(),
            commit.rev().as_str().to_owned(),
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("commit event identity is invalid").with_source(error),
            )
        })?;
        let commit_identity = PdsEventIdentity::new(namespace.clone(), commit_provenance);
        let commit_cursor =
            PdsEventCursor::new(namespace, generation_identity.clone(), commit_sequence).map_err(
                |error| {
                    PdsContextError::Internal(
                        ServerFailure::new("commit event cursor is invalid").with_source(error),
                    )
                },
            )?;
        let commit_coverage = PdsEventCoverage::new(
            source_identity,
            generation_identity,
            vec![did.as_str().to_owned()],
            vec!["#commit".to_owned()],
            public_sync_auth_scope.clone(),
            1024,
            commit_sequence,
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("commit event coverage is invalid").with_source(error),
            )
        })?;
        let (commit_receipt, commit_witness) = neco_atproto_sync::verify_repository_event(
            manager.store(),
            &commit_identity,
            commit_cid,
            commit.prev(),
            &commit_payload,
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("commit event verification failed").with_source(error),
            )
        })?;
        let commit_ops =
            crate::repo_ops::derive_repository_ops(manager.store(), commit.prev(), commit)
                .map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new("repository operation derivation failed")
                            .with_source(cause),
                    )
                })?;
        let commit_event = crate::persistent_state::DurableEvent::new(
            commit_identity,
            generation,
            commit_cursor,
            sequenced_at.clone(),
            "#commit".to_owned(),
            commit.rev().as_str().to_owned(),
            commit_payload,
            commit_ops,
            commit_receipt,
            commit_witness,
            commit_coverage,
            public_sync_auth_scope,
            public_sync_identity,
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("durable commit event is invalid").with_source(error),
            )
        })?;
        events = vec![identity_event, events.remove(0), commit_event];
    }
    let revoked_sessions = if matches!(&action, AccountTransitionAction::Delete { .. }) {
        let persistent = repository_store.persistent().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository state lock failed").with_source(error),
            )
        })?;
        persistent.sessions_for_did(did.as_str()).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("session inventory loading failed").with_source(error),
            )
        })?
    } else {
        std::collections::BTreeMap::new()
    };
    let (revoked_oauth_tokens, revoked_oauth_auth_codes) = if matches!(
        &action,
        AccountTransitionAction::Deactivate { .. }
            | AccountTransitionAction::Suspend
            | AccountTransitionAction::Takedown
            | AccountTransitionAction::Delete { .. }
            | AccountTransitionAction::ExternalObservation { active: false, .. }
    ) {
        let persistent = repository_store.persistent().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository state lock failed").with_source(error),
            )
        })?;
        crate::oauth::service::collect_oauth_keys_for_did(
            persistent.metadata().as_ref(),
            did.as_str(),
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("OAuth credential inventory loading failed").with_source(error),
            )
        })?
    } else {
        (Vec::new(), Vec::new())
    };
    let journal = crate::persistent_state::AccountTransitionJournal::new(
        transition.clone(),
        did.as_str().to_owned(),
        next_account_bytes,
        authority_receipt,
        events.clone(),
        revoked_sessions,
    )
    .and_then(|journal| journal.with_revoked_oauth(revoked_oauth_tokens, revoked_oauth_auth_codes))
    .map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new("account journal construction failed").with_source(error),
        )
    })?;
    let activation_receipt = journal.activation_receipt().cloned();
    repository_store
        .publish_account_transition(journal)
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account publication failed").with_source(error),
            )
        })?;
    if let Some(bus) = &core.event_bus {
        for event in &events {
            let frame = crate::firehose::durable_event_frames_since(
                std::slice::from_ref(event),
                event.cursor() - 1,
            )
            .map_err(|cause| {
                PdsContextError::Internal(
                    ServerFailure::new("durable event frame encoding failed").with_source(cause),
                )
            })?
            .into_iter()
            .next()
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new("durable event frame is absent"))
            })?;
            bus.publish_durable(frame).map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("durable event publication failed").with_source(error),
                )
            })?;
        }
    }
    Ok(account_transition_output(
        did,
        next,
        activation_receipt.as_ref(),
    ))
}

pub trait AccountLifecycleAdministrationPort {
    fn activate(
        &mut self,
        did: &Did,
        capability_identity: &str,
        observed_at: &str,
    ) -> Result<crate::persistent_state::ActivationEventReceipt, PdsContextError>;

    fn suspend(
        &mut self,
        did: &Did,
        capability_identity: &str,
        observed_at: &str,
    ) -> Result<(), PdsContextError>;

    fn takedown(
        &mut self,
        did: &Did,
        capability_identity: &str,
        observed_at: &str,
    ) -> Result<(), PdsContextError>;

    fn observe(
        &mut self,
        did: &Did,
        active: bool,
        status: Option<&str>,
        capability_identity: &str,
        observed_at: &str,
    ) -> Result<(), PdsContextError>;
}

pub(crate) struct PersistentAccountLifecycleAdministration<'a> {
    core: &'a mut PdsCore,
}

pub(crate) fn account_lifecycle_administration(
    core: &mut PdsCore,
) -> PersistentAccountLifecycleAdministration<'_> {
    PersistentAccountLifecycleAdministration { core }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountAdministrationCommand {
    Suspend,
    Takedown,
    Observe {
        active: bool,
        status: Option<String>,
    },
}

impl AccountLifecycleAdministrationPort for PersistentAccountLifecycleAdministration<'_> {
    fn activate(
        &mut self,
        did: &Did,
        capability_identity: &str,
        observed_at: &str,
    ) -> Result<crate::persistent_state::ActivationEventReceipt, PdsContextError> {
        let output = transition_persistent_account(
            self.core,
            did,
            AccountTransitionAction::Activate,
            capability_identity,
            observed_at,
        )?;
        let transition_identity = output
            .get("activationEventReceipt")
            .and_then(|value| value.get("transitionRequestIdentity"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new("activation event receipt is absent"))
            })?;
        let persistent = self.core.repository_store.persistent().map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("repository state lock failed").with_source(error),
            )
        })?;
        persistent
            .get_activation_event_receipt(transition_identity)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("activation event receipt reading failed")
                        .with_source(error),
                )
            })?
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new("activation event receipt is absent"))
            })
    }

    fn suspend(
        &mut self,
        did: &Did,
        capability_identity: &str,
        observed_at: &str,
    ) -> Result<(), PdsContextError> {
        transition_persistent_account(
            self.core,
            did,
            AccountTransitionAction::Suspend,
            capability_identity,
            observed_at,
        )?;
        Ok(())
    }

    fn takedown(
        &mut self,
        did: &Did,
        capability_identity: &str,
        observed_at: &str,
    ) -> Result<(), PdsContextError> {
        transition_persistent_account(
            self.core,
            did,
            AccountTransitionAction::Takedown,
            capability_identity,
            observed_at,
        )?;
        Ok(())
    }

    fn observe(
        &mut self,
        did: &Did,
        active: bool,
        status: Option<&str>,
        capability_identity: &str,
        observed_at: &str,
    ) -> Result<(), PdsContextError> {
        let status = status
            .map(PreservedAccountStatus::from_wire)
            .transpose()
            .map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("invalid account status").with_source(cause),
                )
            })?;
        transition_persistent_account(
            self.core,
            did,
            AccountTransitionAction::ExternalObservation { active, status },
            capability_identity,
            observed_at,
        )?;
        Ok(())
    }
}

fn availability_json(did: &Did, availability: &AccountAvailability) -> JsonValue {
    JsonValue::Obj(vec![
        ("did".to_owned(), JsonValue::Str(did.as_str().to_owned())),
        (
            "active".to_owned(),
            JsonValue::Bool(availability.is_available()),
        ),
        (
            "status".to_owned(),
            availability
                .status()
                .map(|status| JsonValue::Str(status.as_wire().to_owned()))
                .unwrap_or(JsonValue::Null),
        ),
        (
            "observationRevision".to_owned(),
            JsonValue::Num((availability.receipt().observation_revision()).into()),
        ),
    ])
}

fn account_transition_output(
    did: &Did,
    availability: &AccountAvailability,
    activation_receipt: Option<&crate::persistent_state::ActivationEventReceipt>,
) -> JsonValue {
    let mut output = availability_json(did, availability);
    if let (JsonValue::Obj(fields), Some(receipt)) = (&mut output, activation_receipt) {
        fields.push(("activationEventReceipt".to_owned(), receipt.wire_value()));
    }
    output
}

fn extract_handle_from_input(input: &JsonValue) -> Result<String, PdsContextError> {
    match input {
        JsonValue::Str(s) => Ok(s.clone()),
        JsonValue::Obj(_) => input
            .get("handle")
            .and_then(|v| v.as_str())
            .ok_or_else(|| PdsContextError::InvalidRequest(ServerFailure::new("handle required")))
            .map(|s| s.to_owned()),
        _ => Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "handle required",
        ))),
    }
}

fn extract_validated_handle_from_input(input: &JsonValue) -> Result<Handle, PdsContextError> {
    match input {
        JsonValue::Str(s) => Handle::new(s).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("invalid handle")
                    .with_subject(cause.input())
                    .with_source(cause),
            )
        }),
        JsonValue::Obj(_) => {
            let s = input
                .get("validated-handle")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    PdsContextError::InvalidRequest(ServerFailure::new("validated-handle required"))
                })?;
            Handle::new(s).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("invalid handle")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })
        }
        _ => Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "handle required",
        ))),
    }
}

fn extract_unique_handle_from_input(input: &JsonValue) -> Result<Handle, PdsContextError> {
    match input {
        JsonValue::Str(s) => Handle::new(s).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("invalid handle")
                    .with_subject(cause.input())
                    .with_source(cause),
            )
        }),
        JsonValue::Obj(_) => {
            let s = input
                .get("unique-handle")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    PdsContextError::InvalidRequest(ServerFailure::new("unique-handle required"))
                })?;
            Handle::new(s).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("invalid handle")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })
        }
        _ => Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "handle required",
        ))),
    }
}

fn extract_password_from_input(input: &JsonValue) -> Result<String, PdsContextError> {
    match input {
        JsonValue::Str(s) => Ok(s.clone()),
        JsonValue::Obj(_) => input
            .get("password")
            .and_then(|v| v.as_str())
            .ok_or_else(|| PdsContextError::InvalidRequest(ServerFailure::new("password required")))
            .map(|s| s.to_owned()),
        _ => Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "password required",
        ))),
    }
}

fn extract_did_str_from_input(input: &JsonValue) -> Result<String, PdsContextError> {
    match input {
        JsonValue::Str(s) => Ok(s.clone()),
        JsonValue::Obj(_) => input
            .get("did")
            .and_then(|v| v.as_str())
            .ok_or_else(|| PdsContextError::InvalidRequest(ServerFailure::new("did required")))
            .map(|s| s.to_owned()),
        _ => Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "did required",
        ))),
    }
}

fn lookup_account_by_identifier(
    core: &PdsCore,
    identifier: &str,
) -> Result<crate::core::Account, PdsContextError> {
    let account = if identifier.starts_with("did:") {
        let did = Did::new(identifier.to_owned()).map_err(|_| PdsContextError::Unauthorized)?;
        core.load_account(did.as_str())?
    } else {
        let handle = Handle::new(identifier).map_err(|_| PdsContextError::Unauthorized)?;
        core.load_account_by_handle(handle.as_str())?
    };
    account.ok_or(PdsContextError::Unauthorized)
}

pub(crate) fn validate_handle(
    _core: &mut PdsCore,
    input: JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let handle = extract_handle_from_input(&input)?;
    let validated = Handle::new(&handle).map_err(|cause| {
        PdsContextError::InvalidRequest(
            ServerFailure::new("invalid handle")
                .with_subject(cause.input())
                .with_source(cause),
        )
    })?;
    Ok(JsonValue::Str(validated.as_str().to_owned()))
}

pub(crate) fn store_preferences(
    core: &mut PdsCore,
    did: &Did,
    preferences: JsonValue,
) -> Result<(), PdsContextError> {
    core.preferences.put(did, preferences)
}

pub(crate) fn check_handle_uniqueness(
    core: &mut PdsCore,
    input: JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let handle = extract_validated_handle_from_input(&input)?;
    let existing = core
        .store
        .resolve_handle(handle.as_str())
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("handle uniqueness check failed").with_source(error),
            )
        })?;
    if !existing.is_empty() {
        return Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "handle already taken",
        )));
    }
    Ok(JsonValue::Str(handle.as_str().to_owned()))
}

pub(crate) fn generate_did(
    core: &mut PdsCore,
    input: JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let handle = extract_unique_handle_from_input(&input)?;
    let did = core.generate_plc_did(&handle)?;
    Ok(JsonValue::Str(did.as_str().to_owned()))
}

pub(crate) fn hash(_core: &mut PdsCore, input: JsonValue) -> Result<JsonValue, PdsContextError> {
    let password = extract_password_from_input(&input)?;
    if password.is_empty() {
        return Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "password required",
        )));
    }
    Ok(JsonValue::Str(argon2id_hash_encoded(
        password.as_bytes(),
        Argon2Params::default(),
    )))
}

pub(crate) fn store_account(
    core: &mut PdsCore,
    input: &JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let did_str = input
        .get("did")
        .and_then(|v| v.as_str())
        .ok_or_else(|| PdsContextError::InvalidRequest(ServerFailure::new("did required")))?
        .to_owned();
    let handle_str = input
        .get("unique-handle")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            PdsContextError::InvalidRequest(ServerFailure::new("unique-handle required"))
        })?
        .to_owned();
    let password_hash = input
        .get("password-hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            PdsContextError::InvalidRequest(ServerFailure::new("password-hash required"))
        })?
        .to_owned();
    let email = input
        .get("email")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned());
    let invite_code = input
        .get("inviteCode")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let did = Did::new(did_str.clone()).map_err(|cause| {
        PdsContextError::InvalidRequest(
            ServerFailure::new("invalid did")
                .with_subject(cause.input())
                .with_source(cause),
        )
    })?;
    let handle = Handle::new(&handle_str).map_err(|cause| {
        PdsContextError::InvalidRequest(
            ServerFailure::new("invalid handle")
                .with_subject(cause.input())
                .with_source(cause),
        )
    })?;
    if core
        .store
        .get_account_by_did(did.as_str())
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account lookup failed").with_source(error),
            )
        })?
        .is_some()
    {
        return Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "account already exists",
        )));
    }
    if !core
        .store
        .resolve_handle(handle.as_str())
        .map_err(|error| {
            PdsContextError::Internal(ServerFailure::new("handle lookup failed").with_source(error))
        })?
        .is_empty()
    {
        return Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "handle already taken",
        )));
    }
    let pending = core
        .pending_account_keys
        .remove(did.as_str())
        .ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new(
                "prepared repository key is absent for account",
            ))
        })?;
    let hosted = true;
    let availability =
        AccountAvailability::from_wire(&did, core.pds_endpoint.clone(), true, None, 1).map_err(
            |error| {
                PdsContextError::Internal(
                    ServerFailure::new("account availability admission failed").with_source(error),
                )
            },
        )?;
    let lifecycle_revision = 1;
    let receipt = match core.repository_signing.bind_created_account_key(
        &pending.prepared,
        &did,
        pending.document.raw(),
        availability.receipt().observation_revision(),
        lifecycle_revision,
    ) {
        Ok(receipt) => receipt,
        Err(error) => {
            return Err(PdsContextError::Internal(
                ServerFailure::new("repository key binding failed").with_source(error),
            ));
        }
    };
    if pending.durable_genesis {
        crate::core::crash_account_creation_at("BindBeforeStage");
        core.store
            .advance_pending_plc_genesis(
                handle.as_str(),
                crate::persistent_state::PlcGenesisStage::KeyBound,
                Some(receipt.key_identity.clone()),
            )
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("bound repository key persistence failed")
                        .with_source(error),
                )
            })?;
        crate::core::crash_account_creation_at("KeyBoundStored");
    }
    let receipt_bytes = match receipt.encode() {
        Ok(bytes) => bytes,
        Err(error) => {
            return Err(PdsContextError::Internal(
                ServerFailure::new("account authority receipt encoding failed").with_source(error),
            ));
        }
    };
    let account_json = JsonValue::Obj({
        let mut f = vec![
            ("did".into(), JsonValue::Str(did.as_str().to_owned())),
            ("handle".into(), JsonValue::Str(handle.as_str().to_owned())),
        ];
        if let Some(e) = &email {
            f.push(("email".into(), JsonValue::Str(e.clone())));
        }
        f
    });
    let indexed_at = crate::http::rfc3339_now();
    let account_bytes = serde_json::to_vec(&serde_json::json!({
        "did": did.as_str(),
        "handle": handle.as_str(),
        "email": email,
        "passwordHash": password_hash,
        "indexedAt": indexed_at,
        "hosted": hosted,
        "availability": availability,
        "lifecycle": "EmbeddedPdsActive",
        "lifecycleRevision": lifecycle_revision,
    }))
    .map_err(|e| {
        PdsContextError::Internal(ServerFailure::new("account encoding failed").with_source(e))
    })?;
    let mut repository =
        crate::account_creation::prepare(core, &did, &handle, &receipt, &availability)?;
    core.store.put_account_with_authority(
        did.as_str(),
        handle.as_str(),
        &account_bytes,
        &receipt.key_identity,
        &receipt_bytes,
        &repository,
        core.admin_config.invite_code_required,
        invite_code.as_deref(),
        &indexed_at,
    )?;
    repository
        .manager
        .store_mut()
        .flush_pending()
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("account repository block flush failed").with_source(error),
            )
        })?;
    crate::core::crash_account_creation_at("AccountPublishedBeforeResponse");
    let _ = core
        .repository_signing
        .discard_account_key(&pending.prepared);
    core.get_or_create_repo(&did)?
        .state
        .restore_commit_manager(repository.manager.clone());
    crate::account_creation::publish(core, &did, &handle, &repository)?;
    Ok(JsonValue::Obj(vec![
        ("account".into(), account_json.clone()),
        ("account-record".into(), account_json),
    ]))
}

pub(crate) fn validate_credentials(
    core: &mut PdsCore,
    input: &JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let identifier = input
        .get("identifier")
        .and_then(|v| v.as_str())
        .ok_or_else(|| PdsContextError::InvalidRequest(ServerFailure::new("identifier required")))?
        .to_owned();
    let password = input
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| PdsContextError::InvalidRequest(ServerFailure::new("password required")))?
        .to_owned();
    let account = lookup_account_by_identifier(core, &identifier)?;
    if !account.permits_bearer_session()
        || !argon2id_verify(&account.password_hash, password.as_bytes())
    {
        return Err(PdsContextError::Unauthorized);
    }
    let account_json = JsonValue::Obj(vec![
        (
            "did".into(),
            JsonValue::Str(account.did.as_str().to_owned()),
        ),
        (
            "handle".into(),
            JsonValue::Str(account.handle.as_str().to_owned()),
        ),
    ]);
    Ok(JsonValue::Obj(vec![
        ("account".into(), account_json),
        (
            "did".into(),
            JsonValue::Str(account.did.as_str().to_owned()),
        ),
    ]))
}

pub(crate) fn get_account(
    core: &mut PdsCore,
    input: JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let did_str = extract_did_str_from_input(&input)?;
    let did = Did::new(did_str).map_err(|cause| {
        PdsContextError::InvalidRequest(
            ServerFailure::new("invalid did")
                .with_subject(cause.input())
                .with_source(cause),
        )
    })?;
    let account = core
        .load_account(did.as_str())?
        .ok_or(PdsContextError::NotFound)?;
    Ok(JsonValue::Obj(vec![
        (
            "did".into(),
            JsonValue::Str(account.did.as_str().to_owned()),
        ),
        (
            "handle".into(),
            JsonValue::Str(account.handle.as_str().to_owned()),
        ),
    ]))
}

#[cfg(test)]
mod account_domain_tests {
    use super::*;

    fn did() -> Did {
        Did::new("did:plc:accountdomaintest").expect("did")
    }

    #[test]
    fn account_observation_receipt_rejects_every_field_mutation() {
        let availability =
            AccountAvailability::from_wire(&did(), "https://pds.example", true, None, 4)
                .expect("availability");
        let receipt = availability.receipt().clone();
        let mut mutations = Vec::new();
        let mut changed = receipt.clone();
        changed.identity.push('0');
        mutations.push(changed);
        let mut changed = receipt.clone();
        changed.did = "did:plc:otheraccount".to_owned();
        mutations.push(changed);
        let mut changed = receipt.clone();
        changed.endpoint = "https://other.example".to_owned();
        mutations.push(changed);
        let mut changed = receipt;
        changed.observation_revision += 1;
        mutations.push(changed);
        for mutation in mutations {
            assert_eq!(
                mutation.validate(),
                Err(AccountAuthorizationFailure::InvalidObservation)
            );
        }
        let receipt = availability.receipt().clone();
        assert_eq!(
            AccountAvailability::Unavailable {
                status: None,
                receipt: receipt.clone(),
            }
            .validate(),
            Err(AccountAuthorizationFailure::InvalidObservation)
        );
        assert_eq!(
            AccountAvailability::Available {
                status: Some(PreservedAccountStatus::Known(
                    KnownAccountStatus::Deactivated,
                )),
                receipt,
            }
            .validate(),
            Err(AccountAuthorizationFailure::InvalidObservation)
        );
    }

    #[test]
    fn account_status_variant_is_canonical_and_part_of_observation_identity() {
        let known = [
            KnownAccountStatus::Takendown,
            KnownAccountStatus::Suspended,
            KnownAccountStatus::Deleted,
            KnownAccountStatus::Deactivated,
            KnownAccountStatus::Desynchronized,
            KnownAccountStatus::Throttled,
        ];
        for status in &known {
            let wire = status.as_wire();
            let availability =
                AccountAvailability::from_wire(&did(), "https://pds.example", false, Some(wire), 4)
                    .expect("known availability");
            let mut value = serde_json::to_value(&availability).expect("availability value");
            *value
                .pointer_mut("/Unavailable/status")
                .expect("status field") = serde_json::json!({ "Unknown": wire });
            let mutation: AccountAvailability =
                serde_json::from_value(value).expect("mutated availability");
            assert_eq!(
                mutation.validate(),
                Err(AccountAuthorizationFailure::InvalidStatus),
                "known status must not decode as Unknown: {wire}"
            );
            assert_ne!(
                account_availability_identity(
                    false,
                    Some(&PreservedAccountStatus::Known(status.clone()))
                ),
                account_availability_identity(
                    false,
                    Some(&PreservedAccountStatus::Unknown(wire.to_owned()))
                )
            );
        }

        let unknown =
            AccountAvailability::from_wire(&did(), "https://pds.example", false, Some("future"), 4)
                .expect("unknown availability");
        for status in &known {
            let mut value = serde_json::to_value(&unknown).expect("availability value");
            *value
                .pointer_mut("/Unavailable/status")
                .expect("status field") = serde_json::json!({ "Known": status });
            let mutation: AccountAvailability =
                serde_json::from_value(value).expect("mutated availability");
            assert!(mutation.validate().is_err());
        }
    }

    #[test]
    fn grants_bind_every_authorization_input() {
        let did = did();
        let availability =
            AccountAvailability::from_wire(&did, "https://pds.example", true, None, 4)
                .expect("availability");
        let grant =
            authorize_repository_write(&did, true, &availability, true, 9, "session-capability")
                .expect("repository grant");
        let mut changed = grant.clone();
        changed.did = Did::new("did:plc:otheraccount").expect("other did");
        assert!(consume_repository_write_grant(
            &did,
            true,
            &availability,
            true,
            9,
            "session-capability",
            &changed
        )
        .is_err());
        let mut changed = grant.clone();
        changed.observation_identity.push('0');
        assert!(consume_repository_write_grant(
            &did,
            true,
            &availability,
            true,
            9,
            "session-capability",
            &changed
        )
        .is_err());
        let mut changed = grant.clone();
        changed.observation_revision += 1;
        assert!(consume_repository_write_grant(
            &did,
            true,
            &availability,
            true,
            9,
            "session-capability",
            &changed
        )
        .is_err());
        let mut changed = grant.clone();
        changed.lifecycle_revision += 1;
        assert!(consume_repository_write_grant(
            &did,
            true,
            &availability,
            true,
            9,
            "session-capability",
            &changed
        )
        .is_err());
        let mut changed = grant.clone();
        changed.actor_capability_identity.push('0');
        assert!(consume_repository_write_grant(
            &did,
            true,
            &availability,
            true,
            9,
            "session-capability",
            &changed
        )
        .is_err());

        let public = authorize_public_sync(&did, &availability, true, 9).expect("public grant");
        let mut changed = public.clone();
        changed.did = Did::new("did:plc:otheraccount").expect("other did");
        assert!(consume_public_sync_grant(&did, &availability, true, 9, &changed).is_err());
        let mut changed = public.clone();
        changed.observation_identity.push('0');
        assert!(consume_public_sync_grant(&did, &availability, true, 9, &changed).is_err());
        let mut changed = public.clone();
        changed.observation_revision += 1;
        assert!(consume_public_sync_grant(&did, &availability, true, 9, &changed).is_err());
        let mut changed = public;
        changed.lifecycle_revision += 1;
        assert!(consume_public_sync_grant(&did, &availability, true, 9, &changed).is_err());
        assert!(authorize_public_sync(&did, &availability, false, 9).is_err());
        assert!(authorize_public_sync(&did, &availability, true, 0).is_err());

        let unavailable = AccountAvailability::from_wire(
            &did,
            "https://pds.example",
            false,
            Some("deactivated"),
            5,
        )
        .expect("unavailable");
        let grant = authorize_repository_import(&unavailable, &did).expect("import grant");
        assert_eq!(grant.did, did);
        assert_eq!(grant.observation_identity, unavailable.receipt().identity());
        assert_eq!(
            grant.observation_revision,
            unavailable.receipt().observation_revision()
        );
        let other = Did::new("did:plc:otheraccount").expect("other did");
        assert_eq!(
            authorize_repository_import(&unavailable, &other),
            Err(AccountAuthorizationFailure::DidMismatch)
        );
        assert_eq!(
            authorize_repository_import(&availability, &did),
            Err(AccountAuthorizationFailure::OperationDenied)
        );
    }

    #[test]
    fn lifecycle_reducer_accepts_only_defined_transitions_and_is_request_idempotent() {
        let did = did();
        let available = AccountAvailability::from_wire(&did, "https://pds.example", true, None, 1)
            .expect("available");
        assert_eq!(
            reduce_account_transition(
                &available,
                AccountTransitionAction::Activate,
                "actor-capability",
                "2026-07-17T00:00:00Z",
            ),
            Err(AccountAuthorizationFailure::OperationDenied)
        );
        let first = reduce_account_transition(
            &available,
            AccountTransitionAction::Deactivate { delete_after: None },
            "actor-capability",
            "2026-07-17T00:00:00Z",
        )
        .expect("deactivate");
        assert_eq!(
            reduce_account_transition(
                &available,
                AccountTransitionAction::Deactivate { delete_after: None },
                "actor-capability",
                "not-rfc3339",
            ),
            Err(AccountAuthorizationFailure::InvalidObservation)
        );
        let repeated = reduce_account_transition(
            &available,
            AccountTransitionAction::Deactivate { delete_after: None },
            "actor-capability",
            "2026-07-17T00:00:00Z",
        )
        .expect("same request");
        assert_eq!(first, repeated);
        let activated = reduce_account_transition(
            first.availability(),
            AccountTransitionAction::Activate,
            "actor-capability",
            "2026-07-17T00:00:01Z",
        )
        .expect("activate");
        assert!(activated.availability().is_available());
        assert_eq!(
            activated.availability().policy(),
            AccountStatusPolicy::Normal
        );
    }
}
