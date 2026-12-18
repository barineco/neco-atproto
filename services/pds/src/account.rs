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
            return Err(AccountAuthorizationFailure::invalid_observation());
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
        Did::new(&self.did)
            .map_err(AccountAuthorizationFailure::invalid_observation_with_source)?;
        if self.endpoint.is_empty()
            || self.observation_revision == 0
            || self.identity != self.compute_identity()?
        {
            return Err(AccountAuthorizationFailure::invalid_observation());
        }
        Ok(())
    }

    pub(crate) fn validate_availability(
        &self,
        active: bool,
        status: Option<&PreservedAccountStatus>,
    ) -> Result<(), AccountAuthorizationFailure> {
        self.validate()?;
        if self.availability_identity != account_availability_identity(active, status)? {
            return Err(AccountAuthorizationFailure::invalid_observation());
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
    pub(crate) fn from_derived(
        active: bool,
        status: Option<PreservedAccountStatus>,
        receipt: AccountObservationReceipt,
    ) -> Self {
        if active {
            Self::Available { status, receipt }
        } else {
            Self::Unavailable { status, receipt }
        }
    }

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

#[derive(Debug)]
pub enum AccountAuthorizationFailure {
    InvalidStatus,
    InvalidObservation {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    DidMismatch,
    EndpointMismatch,
    StaleObservation,
    OperationDenied,
    LifecycleInactive,
    EmailTokenInvalid {
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    DeletionTokenExpired,
    Hash(ContentHashFailure),
    EventIdentity(neco_atproto_sync::PdsEventFailure),
}

impl AccountAuthorizationFailure {
    pub fn invalid_observation() -> Self {
        Self::InvalidObservation { source: None }
    }

    pub fn invalid_observation_with_source(
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::InvalidObservation {
            source: Some(Box::new(source)),
        }
    }

    pub fn email_token_invalid() -> Self {
        Self::EmailTokenInvalid { source: None }
    }

    pub fn email_token_invalid_with_source(
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::EmailTokenInvalid {
            source: Some(Box::new(source)),
        }
    }
}

impl core::fmt::Display for AccountAuthorizationFailure {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for AccountAuthorizationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidObservation { source } | Self::EmailTokenInvalid { source } => source
                .as_deref()
                .map(|err| err as &(dyn std::error::Error + 'static)),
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
        Did::new(&self.did)
            .map_err(AccountAuthorizationFailure::email_token_invalid_with_source)?;
        if self.token_identity.len() != 64
            || self.issued_at >= self.expires_at
            || self.request_revision == 0
        {
            return Err(AccountAuthorizationFailure::email_token_invalid());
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
            .map_err(AccountAuthorizationFailure::invalid_observation_with_source)?,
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
        return Err(AccountAuthorizationFailure::invalid_observation());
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
                ServerFailure::new("authorize_persistent_public_sync", "account loading failed")
                    .with_source(error),
            )
        })?
        .ok_or(PdsContextError::NotFound)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new(
                "authorize_persistent_public_sync",
                "account JSON decoding failed",
            )
            .with_source(error),
        )
    })?;
    let declaration: crate::account_lifecycle::AccountDeclaration =
        serde_json::from_value(value.get("stateDeclaration").cloned().ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new(
                "authorize_persistent_public_sync",
                "stateDeclaration is absent",
            ))
        })?)
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "authorize_persistent_public_sync",
                    "account stateDeclaration decoding failed",
                )
                .with_source(error),
            )
        })?;
    let availability =
        crate::account_lifecycle::derive_availability(&declaration).map_err(|err| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "authorize_persistent_public_sync",
                    "account stateDeclaration validation failed",
                )
                .with_source(err),
            )
        })?;
    let lifecycle_active = availability.is_available();
    let lifecycle_revision = declaration.lifecycle_revision;
    let grant = authorize_public_sync(did, &availability, lifecycle_active, lifecycle_revision)
        .map_err(|err| {
            PdsContextError::ForbiddenWithSource(
                ServerFailure::new(
                    "authorize_persistent_public_sync",
                    "public sync authorization failed",
                )
                .with_source(err),
            )
        })?;
    consume_public_sync_grant(
        did,
        &availability,
        lifecycle_active,
        lifecycle_revision,
        &grant,
    )
    .map_err(|err| {
        PdsContextError::ForbiddenWithSource(
            ServerFailure::new(
                "authorize_persistent_public_sync",
                "public sync grant consumption failed",
            )
            .with_source(err),
        )
    })?;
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

fn is_canonical_transition_time(value: &str) -> bool {
    value.len() == 20 && value.ends_with('Z') && neco_atproto_core::Datetime::new(value).is_ok()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTransitionReceipt {
    request_identity: String,
    actor_capability_identity: String,
    action: crate::account_lifecycle::AccountAction,
    previous_availability: AccountAvailability,
    previous_observation_revision: u64,
    result_observation_revision: u64,
    transition_time: String,
    availability: AccountAvailability,
    #[serde(default)]
    previous_declaration: Option<crate::account_lifecycle::AccountDeclaration>,
    #[serde(default)]
    declaration: Option<crate::account_lifecycle::AccountDeclaration>,
    #[serde(default)]
    deletion_token_identity: Option<String>,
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

    pub(crate) fn previous_availability(&self) -> &AccountAvailability {
        &self.previous_availability
    }

    pub(crate) fn result_observation_revision(&self) -> u64 {
        self.result_observation_revision
    }

    pub(crate) fn action(&self) -> &crate::account_lifecycle::AccountAction {
        &self.action
    }

    pub(crate) fn declaration(&self) -> Option<&crate::account_lifecycle::AccountDeclaration> {
        self.declaration.as_ref()
    }

    pub(crate) fn deletion_token_identity(&self) -> Option<&str> {
        self.deletion_token_identity.as_deref()
    }

    pub(crate) fn is_activating(&self) -> bool {
        !self.previous_availability.is_available() && self.availability.is_available()
    }

    fn compute_transition_request_identity(
        current_declaration: &crate::account_lifecycle::AccountDeclaration,
        action: &crate::account_lifecycle::AccountAction,
        actor_capability_identity: &str,
        observed_at: &str,
    ) -> Result<String, AccountAuthorizationFailure> {
        let request_bytes = format!(
            "account-transition-v2\u{1f}{}\u{1f}{action:?}\u{1f}{}\u{1f}{}\u{1f}{}",
            current_declaration.receipt.identity(),
            actor_capability_identity,
            current_declaration.receipt.observation_revision(),
            observed_at,
        );
        sha256_hex(request_bytes.as_bytes()).map_err(AccountAuthorizationFailure::Hash)
    }

    pub(crate) fn from_declarations(
        current_declaration: &crate::account_lifecycle::AccountDeclaration,
        next_declaration: &crate::account_lifecycle::AccountDeclaration,
        action: crate::account_lifecycle::AccountAction,
        actor_capability_identity: impl Into<String>,
        deletion_token_identity: Option<String>,
        observed_at: &str,
    ) -> Result<Self, AccountAuthorizationFailure> {
        let current = crate::account_lifecycle::derive_availability(current_declaration)?;
        let next = crate::account_lifecycle::derive_availability(next_declaration)?;
        let actor_capability_identity = actor_capability_identity.into();
        let request_identity = Self::compute_transition_request_identity(
            current_declaration,
            &action,
            &actor_capability_identity,
            observed_at,
        )?;
        let receipt = Self {
            request_identity,
            actor_capability_identity,
            action,
            previous_availability: current,
            previous_observation_revision: current_declaration.receipt.observation_revision(),
            result_observation_revision: next_declaration.receipt.observation_revision(),
            transition_time: observed_at.to_owned(),
            availability: next,
            previous_declaration: Some(current_declaration.clone()),
            declaration: Some(next_declaration.clone()),
            deletion_token_identity,
            publication: None,
        };
        receipt.validate_transition()?;
        Ok(receipt)
    }

    pub(crate) fn validate(&self) -> Result<(), AccountAuthorizationFailure> {
        self.validate_transition()?;
        let publication = self
            .publication
            .as_ref()
            .ok_or_else(AccountAuthorizationFailure::invalid_observation)?;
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
            return Err(AccountAuthorizationFailure::invalid_observation());
        }
        let account: serde_json::Value = serde_json::from_slice(&publication.account_bytes)
            .map_err(AccountAuthorizationFailure::invalid_observation_with_source)?;
        let authority: serde_json::Value =
            serde_json::from_slice(&publication.authority_receipt)
                .map_err(AccountAuthorizationFailure::invalid_observation_with_source)?;
        if let Some(expected_decl) = &self.declaration {
            let stored_decl: crate::account_lifecycle::AccountDeclaration = serde_json::from_value(
                account
                    .get("stateDeclaration")
                    .cloned()
                    .ok_or_else(AccountAuthorizationFailure::invalid_observation)?,
            )
            .map_err(AccountAuthorizationFailure::invalid_observation_with_source)?;
            if &stored_decl != expected_decl
                || crate::account_lifecycle::derive_availability(&stored_decl)? != self.availability
                || authority
                    .get("lifecycleRevision")
                    .and_then(serde_json::Value::as_u64)
                    != Some(expected_decl.lifecycle_revision)
            {
                return Err(AccountAuthorizationFailure::invalid_observation());
            }
        }
        if account.get("did").and_then(serde_json::Value::as_str)
            != Some(self.availability.receipt().did())
            || authority
                .get("accountObservationRevision")
                .and_then(serde_json::Value::as_u64)
                != Some(self.result_observation_revision)
            || authority.get("did").and_then(serde_json::Value::as_str)
                != Some(self.availability.receipt().did())
        {
            return Err(AccountAuthorizationFailure::invalid_observation());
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
            return Err(AccountAuthorizationFailure::invalid_observation());
        }
        match (&self.previous_declaration, &self.declaration) {
            (Some(prev_decl), Some(next_decl)) => {
                if crate::account_lifecycle::derive_availability(prev_decl)?
                    != self.previous_availability
                    || crate::account_lifecycle::derive_availability(next_decl)?
                        != self.availability
                    || prev_decl.lifecycle_revision.checked_add(1)
                        != Some(next_decl.lifecycle_revision)
                    || prev_decl.receipt.observation_revision().checked_add(1)
                        != Some(next_decl.receipt.observation_revision())
                    || prev_decl.did != next_decl.did
                    || self.request_identity
                        != Self::compute_transition_request_identity(
                            prev_decl,
                            &self.action,
                            &self.actor_capability_identity,
                            &self.transition_time,
                        )?
                {
                    return Err(AccountAuthorizationFailure::invalid_observation());
                }
                let actor = if self.actor_capability_identity == prev_decl.did.as_str() {
                    crate::account_lifecycle::AccountActor::Owner {
                        did: prev_decl.did.clone(),
                    }
                } else {
                    crate::account_lifecycle::AccountActor::Administrator {
                        identity: self.actor_capability_identity.clone(),
                    }
                };
                match crate::account_lifecycle::transition_account(
                    prev_decl,
                    &self.action,
                    &actor,
                    &self.transition_time,
                ) {
                    Ok(crate::account_lifecycle::AccountTransitionOutcome::Applied {
                        next: expected_next,
                        ..
                    }) if &expected_next == next_decl => {}
                    _ => return Err(AccountAuthorizationFailure::invalid_observation()),
                }
            }
            (None, None) => {}
            _ => return Err(AccountAuthorizationFailure::invalid_observation()),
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
            return Err(AccountAuthorizationFailure::invalid_observation());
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
            .ok_or_else(AccountAuthorizationFailure::invalid_observation)?;
        let event_grant = authorize_account_event(&self.previous_availability, &self.availability)?;
        let did = Did::new(self.availability.receipt().did())
            .map_err(AccountAuthorizationFailure::invalid_observation_with_source)?;
        let expected_payload = neco_atproto_sync::encode_account_event(
            publication.cursor,
            &did,
            event.sequenced_at(),
            self.availability.is_available(),
            self.availability
                .status()
                .map(PreservedAccountStatus::as_wire),
        )
        .map_err(AccountAuthorizationFailure::invalid_observation_with_source)?;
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
            return Err(AccountAuthorizationFailure::invalid_observation());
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

pub(crate) struct TransitionOutcomeOutput {
    pub(crate) declaration: crate::account_lifecycle::AccountDeclaration,
    pub(crate) output: JsonValue,
}

pub(crate) fn transition_persistent_account(
    core: &mut PdsCore,
    did: &Did,
    action: crate::account_lifecycle::AccountAction,
    actor: &crate::account_lifecycle::AccountActor,
    deletion_token_identity: Option<String>,
    observed_at: &str,
) -> Result<TransitionOutcomeOutput, PdsContextError> {
    let account_bytes = core
        .store
        .get_account_by_did(did.as_str())
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("transition_persistent_account", "account loading failed")
                    .with_source(error),
            )
        })?
        .ok_or(PdsContextError::NotFound)?;
    let mut value: serde_json::Value = serde_json::from_slice(&account_bytes).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new(
                "transition_persistent_account",
                "account JSON decoding failed",
            )
            .with_source(error),
        )
    })?;
    let current_declaration: crate::account_lifecycle::AccountDeclaration =
        serde_json::from_value(value.get("stateDeclaration").cloned().ok_or_else(|| {
            PdsContextError::Internal(ServerFailure::new(
                "transition_persistent_account",
                "stateDeclaration is absent",
            ))
        })?)
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "transition_persistent_account",
                    "account stateDeclaration decoding failed",
                )
                .with_source(error),
            )
        })?;
    let current =
        crate::account_lifecycle::derive_availability(&current_declaration).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "transition_persistent_account",
                    "account stateDeclaration validation failed",
                )
                .with_source(error),
            )
        })?;

    let outcome = crate::account_lifecycle::transition_account(
        &current_declaration,
        &action,
        actor,
        observed_at,
    )
    .map_err(|err| match err {
        crate::account_lifecycle::AccountTransitionFailure::Refused(refusal) => {
            PdsContextError::ForbiddenWithSource(
                ServerFailure::new(
                    "transition_persistent_account",
                    refusal.condition().as_str(),
                )
                .with_source(refusal),
            )
        }
        crate::account_lifecycle::AccountTransitionFailure::Authorization(cause) => {
            PdsContextError::Internal(
                ServerFailure::new(
                    "transition_persistent_account",
                    "account transition authorization failed",
                )
                .with_source(cause),
            )
        }
    })?;

    let next_declaration = match outcome {
        crate::account_lifecycle::AccountTransitionOutcome::Unchanged => {
            return Ok(TransitionOutcomeOutput {
                declaration: current_declaration,
                output: account_transition_output(did, &current, None),
            });
        }
        crate::account_lifecycle::AccountTransitionOutcome::Applied { next, .. } => next,
    };

    let next =
        crate::account_lifecycle::derive_availability(&next_declaration).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "transition_persistent_account",
                    "derived account availability failed",
                )
                .with_source(error),
            )
        })?;
    let transition = AccountTransitionReceipt::from_declarations(
        &current_declaration,
        &next_declaration,
        action,
        actor.capability_identity(),
        deletion_token_identity,
        observed_at,
    )
    .map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new(
                "transition_persistent_account",
                "transition request identity failed",
            )
            .with_source(error),
        )
    })?;

    let account_event_capability_identity = authorize_account_event(&current, &next)
        .map_err(|err| {
            PdsContextError::ForbiddenWithSource(
                ServerFailure::new(
                    "transition_persistent_account",
                    "account event authorization failed",
                )
                .with_source(err),
            )
        })?
        .identity()
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "transition_persistent_account",
                    "account event grant identity failed",
                )
                .with_source(error),
            )
        })?;
    let object = value.as_object_mut().ok_or_else(|| {
        PdsContextError::Internal(ServerFailure::new(
            "transition_persistent_account",
            "account is not an object",
        ))
    })?;
    object.remove("availability");
    object.remove("lifecycle");
    object.remove("lifecycleRevision");
    object.remove("scheduledDeleteAfter");
    object.remove("credentialsRevoked");
    object.insert(
        "stateDeclaration".to_owned(),
        serde_json::to_value(&next_declaration).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "transition_persistent_account",
                    "account stateDeclaration encoding failed",
                )
                .with_source(error),
            )
        })?,
    );
    let lifecycle_revision = next_declaration.lifecycle_revision;
    let next_account_bytes = serde_json::to_vec(&value).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new(
                "transition_persistent_account",
                "account JSON encoding failed",
            )
            .with_source(error),
        )
    })?;

    let sequenced_at = neco_atproto_sync::producer::sequence_time().map_err(|cause| {
        PdsContextError::Internal(
            ServerFailure::new(
                "transition_persistent_account",
                "event sequencing clock failed",
            )
            .with_source(cause),
        )
    })?;
    let account_handle = core
        .load_account(did.as_str())?
        .ok_or(PdsContextError::NotFound)?
        .handle;
    let is_activating = !current.is_available() && next.is_available();
    let activation_commit = if is_activating {
        let public_sync_identity = authorize_public_sync(did, &next, true, lifecycle_revision)
            .map_err(|err| {
                PdsContextError::ForbiddenWithSource(
                    ServerFailure::new(
                        "transition_persistent_account",
                        "public sync authorization failed",
                    )
                    .with_source(err),
                )
            })?
            .identity()
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "transition_persistent_account",
                        "public sync grant identity failed",
                    )
                    .with_source(error),
                )
            })?;
        let entry = core.repo(did).ok_or_else(|| {
            PdsContextError::Unavailable(ServerFailure::new(
                "transition_persistent_account",
                "activation repository is absent",
            ))
        })?;
        let manager = entry.state.commit_manager();
        let (commit_cid, commit) = manager.head().ok_or_else(|| {
            PdsContextError::Unavailable(ServerFailure::new(
                "transition_persistent_account",
                "activation repository head is absent",
            ))
        })?;
        let payload = neco_atproto_repo::build_diff_car(manager.store(), commit.prev(), commit_cid)
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "transition_persistent_account",
                        "activation event construction failed",
                    )
                    .with_source(error),
                )
            })?;
        let ops = crate::repo_ops::derive_repository_ops(manager.store(), commit.prev(), commit)
            .map_err(|cause| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "transition_persistent_account",
                        "repository operation derivation failed",
                    )
                    .with_source(cause),
                )
            })?;
        Some(
            crate::write_transaction::repository::AccountActivationCommitDraft {
                public_sync_capability_identity: public_sync_identity,
                revision: commit.rev().as_str().to_owned(),
                payload,
                ops,
                commit_cid: commit_cid.clone(),
                previous_commit_cid: commit.prev().cloned(),
            },
        )
    } else {
        None
    };
    let next_availability = next.clone();
    let observation_revision = next_availability.receipt().observation_revision();
    let intent = crate::write_transaction::repository::AccountTransitionIntent {
        did: did.clone(),
        handle: account_handle,
        receipt: transition,
        account_bytes: next_account_bytes,
        account_observation_revision: observation_revision,
        lifecycle_revision,
        server_did: core.server_did.clone(),
        pds_endpoint: core.pds_endpoint.clone(),
        sequenced_at,
        account_event_capability_identity,
        activation_commit,
    };
    let outcome = core
        .store
        .repository()
        .publish_account_transition(intent)
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new(
                    "transition_persistent_account",
                    "account publication failed",
                )
                .with_source(error),
            )
        })?;
    if let Some(bus) = &core.event_bus {
        for event in &outcome.events {
            let frame = crate::firehose::durable_event_frames_since(
                std::slice::from_ref(event),
                event.cursor() - 1,
            )
            .map_err(|cause| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "transition_persistent_account",
                        "durable event frame encoding failed",
                    )
                    .with_source(cause),
                )
            })?
            .into_iter()
            .next()
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "transition_persistent_account",
                    "durable event frame is absent",
                ))
            })?;
            bus.publish_durable(frame).map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new(
                        "transition_persistent_account",
                        "durable event publication failed",
                    )
                    .with_source(error),
                )
            })?;
        }
    }
    Ok(TransitionOutcomeOutput {
        declaration: next_declaration,
        output: account_transition_output(
            did,
            &next_availability,
            outcome.activation_receipt.as_ref(),
        ),
    })
}

#[cfg(test)]
pub(crate) trait AccountLifecycleAdministrationPort {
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
}

#[cfg(test)]
pub(crate) struct PersistentAccountLifecycleAdministration<'a> {
    core: &'a mut PdsCore,
}

#[cfg(test)]
pub(crate) fn account_lifecycle_administration(
    core: &mut PdsCore,
) -> PersistentAccountLifecycleAdministration<'_> {
    PersistentAccountLifecycleAdministration { core }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(test)]
#[allow(dead_code)]
pub(crate) enum AccountAdministrationCommand {
    Suspend,
    Takedown,
}

#[cfg(test)]
impl AccountLifecycleAdministrationPort for PersistentAccountLifecycleAdministration<'_> {
    fn activate(
        &mut self,
        did: &Did,
        capability_identity: &str,
        observed_at: &str,
    ) -> Result<crate::persistent_state::ActivationEventReceipt, PdsContextError> {
        let actor = crate::account_lifecycle::AccountActor::Administrator {
            identity: capability_identity.to_owned(),
        };
        let result = transition_persistent_account(
            self.core,
            did,
            crate::account_lifecycle::AccountAction::Activate,
            &actor,
            None,
            observed_at,
        )?;
        let transition_identity = result
            .output
            .get("activationEventReceipt")
            .and_then(|value| value.get("transitionRequestIdentity"))
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "activate",
                    "activation event receipt is absent",
                ))
            })?;
        self.core
            .store
            .read(|view| {
                view.get_kv(
                    crate::storage_ports::TABLE_ACTIVATION_EVENT_RECEIPTS,
                    transition_identity,
                )
                .map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new("activate", "activation event receipt reading failed")
                            .with_source(error),
                    )
                })?
                .map(|bytes| {
                    serde_json::from_slice::<crate::persistent_state::ActivationEventReceipt>(
                        &bytes,
                    )
                    .map_err(|error| {
                        PdsContextError::Internal(
                            ServerFailure::new(
                                "activate",
                                "activation event receipt decoding failed",
                            )
                            .with_source(error),
                        )
                    })
                })
                .transpose()
            })
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("activate", "repository state lock failed")
                        .with_source(error),
                )
            })??
            .ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "activate",
                    "activation event receipt is absent",
                ))
            })
    }

    fn suspend(
        &mut self,
        did: &Did,
        capability_identity: &str,
        observed_at: &str,
    ) -> Result<(), PdsContextError> {
        let actor = crate::account_lifecycle::AccountActor::Administrator {
            identity: capability_identity.to_owned(),
        };
        transition_persistent_account(
            self.core,
            did,
            crate::account_lifecycle::AccountAction::Suspend,
            &actor,
            None,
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
        let actor = crate::account_lifecycle::AccountActor::Administrator {
            identity: capability_identity.to_owned(),
        };
        transition_persistent_account(
            self.core,
            did,
            crate::account_lifecycle::AccountAction::Takedown { reference: None },
            &actor,
            None,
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
            JsonValue::Int((availability.receipt().observation_revision()).into()),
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
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "extract_handle_from_input",
                    "handle required",
                ))
            })
            .map(|s| s.to_owned()),
        _ => Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "extract_handle_from_input",
            "handle required",
        ))),
    }
}

fn extract_validated_handle_from_input(input: &JsonValue) -> Result<Handle, PdsContextError> {
    match input {
        JsonValue::Str(s) => Handle::new(s).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("extract_validated_handle_from_input", "invalid handle")
                    .with_subject(cause.input())
                    .with_source(cause),
            )
        }),
        JsonValue::Obj(_) => {
            let s = input
                .get("validated-handle")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    PdsContextError::InvalidRequest(ServerFailure::new(
                        "extract_validated_handle_from_input",
                        "validated-handle required",
                    ))
                })?;
            Handle::new(s).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("extract_validated_handle_from_input", "invalid handle")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })
        }
        _ => Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "extract_validated_handle_from_input",
            "handle required",
        ))),
    }
}

fn extract_unique_handle_from_input(input: &JsonValue) -> Result<Handle, PdsContextError> {
    match input {
        JsonValue::Str(s) => Handle::new(s).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("extract_unique_handle_from_input", "invalid handle")
                    .with_subject(cause.input())
                    .with_source(cause),
            )
        }),
        JsonValue::Obj(_) => {
            let s = input
                .get("unique-handle")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    PdsContextError::InvalidRequest(ServerFailure::new(
                        "extract_unique_handle_from_input",
                        "unique-handle required",
                    ))
                })?;
            Handle::new(s).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("extract_unique_handle_from_input", "invalid handle")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })
        }
        _ => Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "extract_unique_handle_from_input",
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
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "extract_password_from_input",
                    "password required",
                ))
            })
            .map(|s| s.to_owned()),
        _ => Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "extract_password_from_input",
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
            .ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new(
                    "extract_did_str_from_input",
                    "did required",
                ))
            })
            .map(|s| s.to_owned()),
        _ => Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "extract_did_str_from_input",
            "did required",
        ))),
    }
}

fn lookup_account_by_identifier(
    core: &PdsCore,
    identifier: &str,
) -> Result<crate::core::Account, PdsContextError> {
    let account = if identifier.starts_with("did:") {
        let did = Did::new(identifier.to_owned()).map_err(|err| {
            PdsContextError::UnauthorizedWithSource(
                ServerFailure::new("lookup_account_by_identifier", "identifier DID is invalid")
                    .with_source(err),
            )
        })?;
        core.load_account(did.as_str())?
    } else {
        let handle = Handle::new(identifier).map_err(|err| {
            PdsContextError::UnauthorizedWithSource(
                ServerFailure::new(
                    "lookup_account_by_identifier",
                    "identifier handle is invalid",
                )
                .with_source(err),
            )
        })?;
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
            ServerFailure::new("validate_handle", "invalid handle")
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
    crate::preferences::put(&core.store, did, preferences)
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
                ServerFailure::new("check_handle_uniqueness", "handle uniqueness check failed")
                    .with_source(error),
            )
        })?;
    if !existing.is_empty() {
        return Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "check_handle_uniqueness",
            "handle already taken",
        )));
    }
    Ok(JsonValue::Str(handle.as_str().to_owned()))
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn generate_did(
    core: &mut PdsCore,
    input: JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let handle = extract_unique_handle_from_input(&input)?;
    let password_hash = input
        .get("password-hash")
        .and_then(|value| value.as_str())
        .map(str::to_owned)
        .unwrap_or_default();
    let email = input
        .get("email")
        .and_then(|value| value.as_str())
        .map(str::to_owned);
    let invite_code = input
        .get("inviteCode")
        .and_then(|value| value.as_str())
        .map(str::to_owned);
    let env = core.plc_genesis_env()?;
    let mut prepared = crate::core::prepare_plc_genesis_with_hash(
        &env,
        &handle,
        password_hash,
        email,
        invite_code,
    )?;
    match crate::core::submit_plc_genesis(&env, &mut prepared, false)? {
        crate::core::SubmitPlcGenesisOutcome::Ready => {}
        crate::core::SubmitPlcGenesisOutcome::PermanentlyRejected { did, status, .. } => {
            return Err(PdsContextError::Internal(
                ServerFailure::new("generate_did", "PLC genesis rejected by directory")
                    .with_subject(format!("{} (status {status})", did.as_str())),
            ));
        }
    }
    let did = prepared.did.clone();
    core.pending_account_keys.insert(
        did.as_str().to_owned(),
        crate::core::PendingAccountRepositoryKey {
            prepared: prepared.prepared,
            document: prepared.document,
            durable_genesis: true,
            intent: Some(prepared.intent),
        },
    );
    Ok(JsonValue::Str(did.as_str().to_owned()))
}

pub(crate) fn hash(_core: &mut PdsCore, input: JsonValue) -> Result<JsonValue, PdsContextError> {
    let password = extract_password_from_input(&input)?;
    if password.is_empty() {
        return Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "hash",
            "password required",
        )));
    }
    Ok(JsonValue::Str(argon2id_hash_encoded(
        password.as_bytes(),
        Argon2Params::default(),
    )))
}

#[allow(clippy::too_many_arguments)]
#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn commit_prepared_account(
    store: &crate::store_adapter::PdsStoreAdapter,
    repository_signing: &crate::signing::RepositorySigningService,
    server_did: &Did,
    pds_endpoint: &str,
    did: &Did,
    handle: &Handle,
    email: Option<String>,
    password_hash: String,
    prepared: crate::signing::PreparedRepositoryKey,
    document: neco_atproto_identity::types::DidDocument,
    durable_genesis: bool,
    already_key_bound: bool,
    manager: neco_atproto_repo::CommitManager<crate::core::RepoBlockStore>,
    invite_settlement: crate::write_transaction::InviteSettlement,
    creation_intent_id: Option<&str>,
) -> Result<crate::account_creation::CreatedRepository, PdsContextError> {
    let hosted = true;
    let state_declaration =
        crate::account_lifecycle::AccountDeclaration::initial(did.clone(), pds_endpoint.to_owned())
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("store_account", "account declaration admission failed")
                        .with_source(error),
                )
            })?;
    let availability =
        crate::account_lifecycle::derive_availability(&state_declaration).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("store_account", "account availability derivation failed")
                    .with_source(error),
            )
        })?;
    let lifecycle_revision = state_declaration.lifecycle_revision;
    let document_raw =
        crate::contracts::encode_exact_to_serde_value(document.raw()).map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("store_account", "DID document conversion failed")
                    .with_source(error),
            )
        })?;
    let receipt = match repository_signing.bind_created_account_key(
        &prepared,
        did,
        &document_raw,
        availability.receipt().observation_revision(),
        lifecycle_revision,
    ) {
        Ok(receipt) => receipt,
        Err(error) => {
            return Err(PdsContextError::Internal(
                ServerFailure::new("store_account", "repository key binding failed")
                    .with_source(error),
            ));
        }
    };
    if durable_genesis && !already_key_bound {
        crate::core::crash_account_creation_at("BindBeforeStage");
        store
            .transact(
                crate::write_transaction::Operation::PlcGenesis,
                crate::write_transaction::TransactionTarget::Handle(handle.clone()),
                |view| {
                    crate::write_transaction::decide_advance_pending_plc_genesis(
                        view,
                        &crate::write_transaction::AdvancePendingPlcGenesisIntent {
                            handle: handle.as_str().to_owned(),
                            stage: crate::persistent_state::PlcGenesisStage::KeyBound,
                            bound_key_identity: Some(receipt.key_identity.clone()),
                        },
                    )
                },
            )
            .map_err(|error| {
                PdsContextError::Internal(
                    ServerFailure::new("store_account", "bound repository key persistence failed")
                        .with_source(error),
                )
            })?;
        crate::core::crash_account_creation_at("KeyBoundStored");
    }
    let receipt_bytes = match receipt.encode() {
        Ok(bytes) => bytes,
        Err(error) => {
            return Err(PdsContextError::Internal(
                ServerFailure::new("store_account", "account authority receipt encoding failed")
                    .with_source(error),
            ));
        }
    };
    let indexed_at = crate::http::rfc3339_now().map_err(PdsContextError::Internal)?;
    let account_bytes = serde_json::to_vec(&serde_json::json!({
        "did": did.as_str(),
        "handle": handle.as_str(),
        "email": email,
        "passwordHash": password_hash,
        "indexedAt": indexed_at,
        "hosted": hosted,
        "stateDeclaration": state_declaration,
    }))
    .map_err(|e| {
        PdsContextError::Internal(
            ServerFailure::new("store_account", "account encoding failed").with_source(e),
        )
    })?;
    let mut repository = crate::account_creation::prepare_from_manager(
        manager,
        repository_signing,
        server_did,
        pds_endpoint,
        did,
        handle,
        &receipt,
        &availability,
        creation_intent_id,
    )?;
    store.write_blocks(&repository.blocks).map_err(|error| {
        PdsContextError::Internal(
            ServerFailure::new(
                "store_account",
                "account repository block persistence failed",
            )
            .with_source(error),
        )
    })?;
    repository
        .manager
        .store_mut()
        .flush_pending()
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("store_account", "account repository block flush failed")
                    .with_source(error),
            )
        })?;
    if crate::core::fail_account_creation_at("AccountFlush") {
        return Err(PdsContextError::Internal(ServerFailure::new(
            "store_account",
            "account repository block flush failed",
        )));
    }
    crate::core::crash_account_creation_at("BlocksStored");
    crate::core::pause_at(crate::core::PausePoint::AccountAdmitted);
    let intent = crate::write_transaction::AccountCreationIntent {
        did: did.clone(),
        handle: handle.clone(),
        account_bytes,
        key_identity: receipt.key_identity,
        authority_receipt: receipt_bytes,
        head: repository.head.clone(),
        block_cids: repository.blocks.keys().cloned().collect(),
        event_drafts: repository.event_drafts.clone(),
        invite_settlement,
        consumed_at: indexed_at,
    };
    let outcome = store
        .transact(
            crate::write_transaction::Operation::AccountCreation,
            crate::write_transaction::TransactionTarget::Account(did.clone()),
            |view| crate::write_transaction::decide_account_creation(view, &intent),
        )
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("store_account", "account persistence failed")
                    .with_source(error),
            )
        })?;
    match outcome {
        crate::write_transaction::Outcome::Admit(events) => {
            repository.events = events;
        }
        crate::write_transaction::Outcome::Refuse(refusal) => {
            if !durable_genesis {
                let _ = repository_signing.unbind_account_key(did, &intent.key_identity);
            }
            return Err(match refusal {
                crate::write_transaction::Refusal::AccountExists { .. } => {
                    PdsContextError::InvalidRequest(ServerFailure::new(
                        "store_account",
                        "account already exists",
                    ))
                }
                crate::write_transaction::Refusal::HandleTaken { .. } => {
                    PdsContextError::InvalidRequest(ServerFailure::new(
                        "store_account",
                        "handle already taken",
                    ))
                }
                crate::write_transaction::Refusal::InviteRefused { rejection, .. } => {
                    PdsContextError::InvalidInviteCode(rejection)
                }
            });
        }
    }
    crate::core::crash_account_creation_at("AccountPublishedBeforeResponse");
    let _ = repository_signing.discard_account_key(&prepared);
    Ok(repository)
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) fn store_account(
    core: &mut PdsCore,
    input: &JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let did_str = input
        .get("did")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            PdsContextError::InvalidRequest(ServerFailure::new("store_account", "did required"))
        })?
        .to_owned();
    let handle_str = input
        .get("unique-handle")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            PdsContextError::InvalidRequest(ServerFailure::new(
                "store_account",
                "unique-handle required",
            ))
        })?
        .to_owned();
    let req_password_hash = input
        .get("password-hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            PdsContextError::InvalidRequest(ServerFailure::new(
                "store_account",
                "password-hash required",
            ))
        })?
        .to_owned();
    let req_email = input
        .get("email")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned());
    let req_invite_code = input
        .get("inviteCode")
        .and_then(|v| v.as_str())
        .map(str::to_owned);
    let did = Did::new(did_str.clone()).map_err(|cause| {
        PdsContextError::InvalidRequest(
            ServerFailure::new("store_account", "invalid did")
                .with_subject(cause.input())
                .with_source(cause),
        )
    })?;
    let handle = Handle::new(&handle_str).map_err(|cause| {
        PdsContextError::InvalidRequest(
            ServerFailure::new("store_account", "invalid handle")
                .with_subject(cause.input())
                .with_source(cause),
        )
    })?;
    if core
        .store
        .get_account_by_did(did.as_str())
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("store_account", "account lookup failed").with_source(error),
            )
        })?
        .is_some()
    {
        return Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "store_account",
            "account already exists",
        )));
    }
    if !core
        .store
        .resolve_handle(handle.as_str())
        .map_err(|error| {
            PdsContextError::Internal(
                ServerFailure::new("store_account", "handle lookup failed").with_source(error),
            )
        })?
        .is_empty()
    {
        return Err(PdsContextError::InvalidRequest(ServerFailure::new(
            "store_account",
            "handle already taken",
        )));
    }
    let is_migration = input
        .get("migration")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let mut consumed_reserved_did_key: Option<String> = None;
    let pending = match core.pending_account_keys.remove(did.as_str()) {
        Some(pending) => pending,
        None if is_migration => {
            let resolver = core.identity_resolver.as_ref().ok_or_else(|| {
                PdsContextError::Internal(ServerFailure::new(
                    "store_account",
                    "prepared repository key is absent for account",
                ))
            })?;
            let document = {
                let mut guard = match resolver.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => {
                        drop(poisoned);
                        return Err(PdsContextError::Internal(ServerFailure::new(
                            "store_account",
                            "identity resolver mutex poisoned",
                        )));
                    }
                };
                guard.resolve_did(&did).map_err(|error| {
                    PdsContextError::InvalidRequest(
                        ServerFailure::new("store_account", "migration DID resolution failed")
                            .with_subject(did.as_str())
                            .with_source(error),
                    )
                })?
            };
            let raw =
                crate::contracts::encode_exact_to_serde_value(document.raw()).map_err(|error| {
                    PdsContextError::Internal(
                        ServerFailure::new("store_account", "DID document conversion failed")
                            .with_source(error),
                    )
                })?;
            let did_key = crate::signing::document_signing_key(&raw).map_err(|error| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("store_account", "DID document has no valid signing key")
                        .with_subject(did.as_str())
                        .with_source(error),
                )
            })?;
            let prepared = core
                .reserved_signing_keys
                .get(&did_key)
                .cloned()
                .ok_or_else(|| {
                    PdsContextError::InvalidRequest(
                        ServerFailure::new(
                            "store_account",
                            "signing key has not been reserved for DID",
                        )
                        .with_subject(did.as_str()),
                    )
                })?;
            consumed_reserved_did_key = Some(did_key);
            crate::core::PendingAccountRepositoryKey {
                prepared,
                document,
                durable_genesis: false,
                intent: None,
            }
        }
        None => {
            return Err(PdsContextError::Internal(ServerFailure::new(
                "store_account",
                "prepared repository key is absent for account",
            )));
        }
    };
    let (email, password_hash, invite_settlement, already_key_bound, intent_id) =
        if let Some(intent) = &pending.intent {
            let settlement = match &intent.invite_code {
                Some(code) => {
                    crate::write_transaction::InviteSettlement::Reserved { code: code.clone() }
                }
                None => crate::write_transaction::InviteSettlement::None,
            };
            let password_hash = if intent.password_hash.is_empty() {
                req_password_hash
            } else {
                intent.password_hash.clone()
            };
            (
                intent.email.clone(),
                password_hash,
                settlement,
                intent.stage == crate::persistent_state::PlcGenesisStage::KeyBound,
                Some(intent.intent_id.clone()),
            )
        } else {
            (
                req_email,
                req_password_hash,
                crate::write_transaction::InviteSettlement::Admit {
                    presented: req_invite_code,
                    required: core.admin_config.invite_code_required,
                },
                false,
                None,
            )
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
    let manager = core
        .get_or_create_repo(&did)?
        .state
        .commit_manager()
        .clone();
    let repository = commit_prepared_account(
        &core.store,
        &core.repository_signing,
        &core.server_did,
        &core.pds_endpoint,
        &did,
        &handle,
        email,
        password_hash,
        pending.prepared,
        pending.document,
        pending.durable_genesis,
        already_key_bound,
        manager,
        invite_settlement,
        intent_id.as_deref(),
    )?;
    if let Some(did_key) = consumed_reserved_did_key {
        core.reserved_signing_keys.remove(&did_key);
    }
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
        .ok_or_else(|| {
            PdsContextError::InvalidRequest(ServerFailure::new(
                "validate_credentials",
                "identifier required",
            ))
        })?
        .to_owned();
    let password = input
        .get("password")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            PdsContextError::InvalidRequest(ServerFailure::new(
                "validate_credentials",
                "password required",
            ))
        })?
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
            ServerFailure::new("get_account", "invalid did")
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
            assert!(matches!(
                mutation.validate(),
                Err(AccountAuthorizationFailure::InvalidObservation { .. })
            ));
        }
        let receipt = availability.receipt().clone();
        assert!(matches!(
            AccountAvailability::Unavailable {
                status: None,
                receipt: receipt.clone(),
            }
            .validate(),
            Err(AccountAuthorizationFailure::InvalidObservation { .. })
        ));
        assert!(matches!(
            AccountAvailability::Available {
                status: Some(PreservedAccountStatus::Known(
                    KnownAccountStatus::Deactivated,
                )),
                receipt,
            }
            .validate(),
            Err(AccountAuthorizationFailure::InvalidObservation { .. })
        ));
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
            assert!(
                matches!(
                    mutation.validate(),
                    Err(AccountAuthorizationFailure::InvalidStatus)
                ),
                "known status must not decode as Unknown: {wire}"
            );
            assert_ne!(
                account_availability_identity(
                    false,
                    Some(&PreservedAccountStatus::Known(status.clone()))
                )
                .expect("known identity"),
                account_availability_identity(
                    false,
                    Some(&PreservedAccountStatus::Unknown(wire.to_owned()))
                )
                .expect("unknown identity")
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
        assert!(matches!(
            authorize_repository_import(&unavailable, &other),
            Err(AccountAuthorizationFailure::DidMismatch)
        ));
        assert!(matches!(
            authorize_repository_import(&availability, &did),
            Err(AccountAuthorizationFailure::OperationDenied)
        ));
    }

    #[test]
    fn account_declaration_transitions_derive_availability_and_idempotency() {
        use crate::account_lifecycle::{
            derive_availability, transition_account, AccountAction, AccountActor,
            AccountDeclaration, AccountTransitionOutcome,
        };

        let did = did();
        let initial = AccountDeclaration::initial(did.clone(), "https://pds.example")
            .expect("initial declaration");
        let admin = AccountActor::Administrator {
            identity: "actor-capability".to_owned(),
        };
        assert!(matches!(
            transition_account(
                &initial,
                &AccountAction::Activate,
                &admin,
                "2026-07-17T00:00:00Z"
            ),
            Ok(AccountTransitionOutcome::Unchanged)
        ));
        let Ok(AccountTransitionOutcome::Applied {
            next: deactivated, ..
        }) = transition_account(
            &initial,
            &AccountAction::Deactivate { delete_after: None },
            &admin,
            "2026-07-17T00:00:00Z",
        )
        else {
            panic!("expected deactivation to apply");
        };
        assert!(transition_account(
            &initial,
            &AccountAction::Deactivate { delete_after: None },
            &admin,
            "not-rfc3339",
        )
        .is_err());
        assert!(matches!(
            transition_account(
                &deactivated,
                &AccountAction::Deactivate { delete_after: None },
                &admin,
                "2026-07-17T00:00:01Z",
            ),
            Ok(AccountTransitionOutcome::Unchanged)
        ));
        let Ok(AccountTransitionOutcome::Applied {
            next: activated, ..
        }) = transition_account(
            &deactivated,
            &AccountAction::Activate,
            &admin,
            "2026-07-17T00:00:02Z",
        )
        else {
            panic!("expected activation to apply");
        };
        let avail = derive_availability(&activated).expect("availability");
        assert!(avail.is_available());
        assert_eq!(avail.policy(), AccountStatusPolicy::Normal);
    }
}
