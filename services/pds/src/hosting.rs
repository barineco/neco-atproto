//! ホスティング操作ごとの実行結果レシートを定義する。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostingActionAuth {
    /// The action is public and reserves no authenticated subject.
    None,
    /// The action requires an account access subject.
    AccountAccess,
}

/// The twelve public hosting-action NSIDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostingActionNsid {
    ReserveSigningKey,
    CreateAccount,
    ImportRepo,
    ListMissingBlobs,
    UploadBlob,
    GetRecommendedDidCredentials,
    RequestPlcOperationSignature,
    SignPlcOperation,
    SubmitPlcOperation,
    ActivateAccount,
    DeactivateAccount,
    CheckAccountStatus,
}

impl HostingActionNsid {
    pub const ALL: [Self; 12] = [
        Self::ReserveSigningKey,
        Self::CreateAccount,
        Self::ImportRepo,
        Self::ListMissingBlobs,
        Self::UploadBlob,
        Self::GetRecommendedDidCredentials,
        Self::RequestPlcOperationSignature,
        Self::SignPlcOperation,
        Self::SubmitPlcOperation,
        Self::ActivateAccount,
        Self::DeactivateAccount,
        Self::CheckAccountStatus,
    ];

    pub fn as_wire(self) -> &'static str {
        match self {
            Self::ReserveSigningKey => "com.atproto.server.reserveSigningKey",
            Self::CreateAccount => "com.atproto.server.createAccount",
            Self::ImportRepo => "com.atproto.repo.importRepo",
            Self::ListMissingBlobs => "com.atproto.repo.listMissingBlobs",
            Self::UploadBlob => "com.atproto.repo.uploadBlob",
            Self::GetRecommendedDidCredentials => {
                "com.atproto.identity.getRecommendedDidCredentials"
            }
            Self::RequestPlcOperationSignature => {
                "com.atproto.identity.requestPlcOperationSignature"
            }
            Self::SignPlcOperation => "com.atproto.identity.signPlcOperation",
            Self::SubmitPlcOperation => "com.atproto.identity.submitPlcOperation",
            Self::ActivateAccount => "com.atproto.server.activateAccount",
            Self::DeactivateAccount => "com.atproto.server.deactivateAccount",
            Self::CheckAccountStatus => "com.atproto.server.checkAccountStatus",
        }
    }

    pub fn auth(self) -> HostingActionAuth {
        match self {
            Self::ReserveSigningKey | Self::CreateAccount => HostingActionAuth::None,
            _ => HostingActionAuth::AccountAccess,
        }
    }

    /// Whether a successful action moves the account to a different state. The
    /// four query-shaped actions record the same identity before and after.
    pub fn changes_state(self) -> bool {
        !matches!(
            self,
            Self::ListMissingBlobs
                | Self::GetRecommendedDidCredentials
                | Self::SignPlcOperation
                | Self::CheckAccountStatus
        )
    }

    /// Whether the action observes an external DID document interaction whose
    /// request or response digest is part of the receipt.
    fn observes_external(self) -> bool {
        matches!(
            self,
            Self::RequestPlcOperationSignature | Self::SignPlcOperation | Self::SubmitPlcOperation
        )
    }
}

/// The nine typed failure classes a PDS port returns once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostingFailure {
    AuthenticationRequired,
    InvalidRequest,
    InvalidState,
    InvalidRepository,
    InvalidDidOperation,
    ExternalObservationMismatch,
    ResourceLimit,
    StorageFailure,
    TransportFailure,
}

/// The result or the failure of an action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostingOutcome {
    /// A successful action with an opaque output marker for the produced value.
    Result(String),
    /// A failed action classified into one of the nine port failures.
    Failure(HostingFailure),
}

impl HostingOutcome {
    fn is_failure(&self) -> bool {
        matches!(self, Self::Failure(_))
    }

    fn marker(&self) -> String {
        match self {
            Self::Result(value) => format!("result\u{1f}{value}"),
            Self::Failure(failure) => format!("failure\u{1f}{failure:?}"),
        }
    }
}

/// The observation the PDS records for one action, before deriving its receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostingActionObservation {
    pub nsid: HostingActionNsid,
    pub auth_subject: Option<String>,
    pub input: Vec<u8>,
    pub prev_state_identity: String,
    pub did_observation_version: u64,
    pub external_request: Option<Vec<u8>>,
    pub external_response: Option<Vec<u8>>,
    pub outcome: HostingOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostingReceiptError {
    AuthenticationRequired,
    ObservationRejected,
    IdentityMismatch,
    Hash(crate::content_hash::ContentHashFailure),
}

impl core::fmt::Display for HostingReceiptError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for HostingReceiptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Hash(cause) => Some(cause),
            _ => None,
        }
    }
}

/// A receipt bound to exactly one executed hosting action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostingActionReceipt {
    action_identity: String,
    nsid: HostingActionNsid,
    auth: HostingActionAuth,
    auth_subject: Option<String>,
    input_digest: String,
    prev_state_identity: String,
    post_state_identity: String,
    external_request_digest: Option<String>,
    external_response_digest: Option<String>,
    did_observation_version: u64,
    outcome: HostingOutcome,
    artifact_identity: String,
}

impl HostingActionReceipt {
    pub fn action_identity(&self) -> &str {
        &self.action_identity
    }

    pub fn nsid(&self) -> HostingActionNsid {
        self.nsid
    }

    pub fn auth_subject(&self) -> Option<&str> {
        self.auth_subject.as_deref()
    }

    pub fn input_digest(&self) -> &str {
        &self.input_digest
    }

    pub fn prev_state_identity(&self) -> &str {
        &self.prev_state_identity
    }

    pub fn post_state_identity(&self) -> &str {
        &self.post_state_identity
    }

    pub fn did_observation_version(&self) -> u64 {
        self.did_observation_version
    }

    pub fn outcome(&self) -> &HostingOutcome {
        &self.outcome
    }

    /// Whether this receipt records an unchanged state between before and after.
    pub fn is_state_preserving(&self) -> bool {
        self.prev_state_identity == self.post_state_identity
    }

    /// Recompute every bound field and reject any receipt whose action identity,
    /// invariants, or per-action shape no longer hold.
    pub fn validate(&self) -> Result<(), HostingReceiptError> {
        if self.auth != self.nsid.auth() {
            return Err(HostingReceiptError::ObservationRejected);
        }
        match (self.auth, self.outcome.is_failure(), &self.auth_subject) {
            (HostingActionAuth::None, _, Some(_)) => {
                return Err(HostingReceiptError::ObservationRejected)
            }
            (HostingActionAuth::AccountAccess, false, subject)
                if subject.as_deref().is_none_or(str::is_empty) =>
            {
                return Err(HostingReceiptError::AuthenticationRequired)
            }
            _ => {}
        }
        let state_preserving = !self.nsid.changes_state() || self.outcome.is_failure();
        if state_preserving != self.is_state_preserving() {
            return Err(HostingReceiptError::ObservationRejected);
        }
        if !self.nsid.observes_external()
            && (self.external_request_digest.is_some() || self.external_response_digest.is_some())
        {
            return Err(HostingReceiptError::ObservationRejected);
        }
        if matches!(self.nsid, HostingActionNsid::SubmitPlcOperation)
            && !self.outcome.is_failure()
            && (self.did_observation_version == 0 || self.external_request_digest.is_none())
        {
            return Err(HostingReceiptError::ObservationRejected);
        }
        if self.action_identity != self.compute_identity()? {
            return Err(HostingReceiptError::IdentityMismatch);
        }
        Ok(())
    }

    fn compute_identity(&self) -> Result<String, HostingReceiptError> {
        let parts = [
            "hosting-action-receipt-v1".to_owned(),
            format!("{:?}", self.nsid),
            format!("{:?}", self.auth),
            self.auth_subject.clone().unwrap_or_else(|| "-".to_owned()),
            self.input_digest.clone(),
            self.prev_state_identity.clone(),
            self.post_state_identity.clone(),
            self.external_request_digest
                .clone()
                .unwrap_or_else(|| "-".to_owned()),
            self.external_response_digest
                .clone()
                .unwrap_or_else(|| "-".to_owned()),
            self.did_observation_version.to_string(),
            self.outcome.marker(),
            self.artifact_identity.clone(),
        ];
        digest_hex(&parts.join("\u{1f}"))
    }
}

fn digest_hex(input: &str) -> Result<String, HostingReceiptError> {
    crate::content_hash::sha256_hex(input.as_bytes()).map_err(HostingReceiptError::Hash)
}

fn digest_labeled(label: &str, bytes: &[u8]) -> Result<String, HostingReceiptError> {
    let mut input = Vec::with_capacity(label.len() + 1 + bytes.len());
    input.extend_from_slice(label.as_bytes());
    input.push(0x1f);
    input.extend_from_slice(bytes);
    crate::content_hash::sha256_hex(&input).map_err(HostingReceiptError::Hash)
}

pub fn execute_hosting_action(
    observation: &HostingActionObservation,
) -> Result<HostingActionReceipt, HostingReceiptError> {
    let auth = observation.nsid.auth();
    match (
        auth,
        observation.outcome.is_failure(),
        &observation.auth_subject,
    ) {
        (HostingActionAuth::None, _, Some(_)) => {
            return Err(HostingReceiptError::ObservationRejected)
        }
        (HostingActionAuth::AccountAccess, false, subject)
            if subject.as_deref().is_none_or(str::is_empty) =>
        {
            return Err(HostingReceiptError::AuthenticationRequired)
        }
        _ => {}
    }
    if !observation.nsid.observes_external()
        && (observation.external_request.is_some() || observation.external_response.is_some())
    {
        return Err(HostingReceiptError::ObservationRejected);
    }
    let input_digest = digest_hex(&format!(
        "input\u{1f}{}",
        crate::content_hash::sha256_hex(&observation.input).map_err(HostingReceiptError::Hash)?
    ))?;
    let external_request_digest = observation
        .external_request
        .as_ref()
        .map(|bytes| digest_labeled("external-request", bytes))
        .transpose()?;
    let external_response_digest = observation
        .external_response
        .as_ref()
        .map(|bytes| digest_labeled("external-response", bytes))
        .transpose()?;
    let state_preserving = !observation.nsid.changes_state() || observation.outcome.is_failure();
    let post_state_identity = if state_preserving {
        observation.prev_state_identity.clone()
    } else {
        digest_hex(&format!(
            "post-state\u{1f}{:?}\u{1f}{}\u{1f}{}\u{1f}{}",
            observation.nsid,
            observation.prev_state_identity,
            input_digest,
            observation.did_observation_version,
        ))?
    };
    let artifact_identity = digest_hex(&format!(
        "artifact\u{1f}{:?}\u{1f}{}\u{1f}{}",
        observation.nsid,
        observation.outcome.marker(),
        post_state_identity,
    ))?;
    let mut receipt = HostingActionReceipt {
        action_identity: String::new(),
        nsid: observation.nsid,
        auth,
        auth_subject: observation.auth_subject.clone(),
        input_digest,
        prev_state_identity: observation.prev_state_identity.clone(),
        post_state_identity,
        external_request_digest,
        external_response_digest,
        did_observation_version: observation.did_observation_version,
        outcome: observation.outcome.clone(),
        artifact_identity,
    };
    receipt.action_identity = receipt.compute_identity()?;
    receipt.validate()?;
    Ok(receipt)
}

pub fn verify_hosting_receipt(
    observation: &HostingActionObservation,
    receipt: &HostingActionReceipt,
) -> Result<(), HostingReceiptError> {
    receipt.validate()?;
    let expected = execute_hosting_action(observation)?;
    if &expected != receipt {
        return Err(HostingReceiptError::ObservationRejected);
    }
    Ok(())
}

#[cfg(test)]
mod submit_invariant_tests {
    use super::*;

    fn submit_observation() -> HostingActionObservation {
        HostingActionObservation {
            nsid: HostingActionNsid::SubmitPlcOperation,
            auth_subject: Some("did:plc:submitter".to_owned()),
            input: b"submit-input".to_vec(),
            prev_state_identity: "prev-state".to_owned(),
            did_observation_version: 5,
            external_request: Some(b"plc-request-digest".to_vec()),
            external_response: None,
            outcome: HostingOutcome::Result("submitted".to_owned()),
        }
    }

    #[test]
    fn submit_receipt_binds_request_digest_and_leaves_response_absent() {
        let receipt = execute_hosting_action(&submit_observation()).expect("submit receipt");
        assert!(receipt.external_request_digest.is_some());
        assert!(receipt.external_response_digest.is_none());
        assert!(!receipt.is_state_preserving());
        assert!(receipt.validate().is_ok());
    }

    #[test]
    fn submit_success_is_judged_by_request_digest_and_observed_version() {
        assert!(execute_hosting_action(&submit_observation()).is_ok());

        let mut without_request = submit_observation();
        without_request.external_request = None;
        assert_eq!(
            execute_hosting_action(&without_request),
            Err(HostingReceiptError::ObservationRejected)
        );

        let mut without_version = submit_observation();
        without_version.did_observation_version = 0;
        assert_eq!(
            execute_hosting_action(&without_version),
            Err(HostingReceiptError::ObservationRejected)
        );
    }
}
