use std::sync::{Arc, Mutex};

use neco_atproto_core::Did;
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::plc::{AuditLog, SignedPlcOperation, VerifiedPlcState};
use neco_atproto_identity::plc_directory::{
    build_post_request, PlcDirectoryTransport, PlcPostRequest,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmissionOutcome {
    Permanent { status: u16 },
    Transient,
}

#[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub fn classify_submission_failure(failure: &IdentityFailure) -> SubmissionOutcome {
    if failure.kind() != IdentityFailureKind::DirectoryRejected {
        return SubmissionOutcome::Transient;
    }
    let Some(response) = failure.http_observation() else {
        return SubmissionOutcome::Transient;
    };
    let Some(raw_status) = response.status.to_u64() else {
        return SubmissionOutcome::Transient;
    };
    let Ok(status) = u16::try_from(raw_status) else {
        return SubmissionOutcome::Transient;
    };
    if (400..500).contains(&status) && status != 408 && status != 429 {
        SubmissionOutcome::Permanent { status }
    } else {
        SubmissionOutcome::Transient
    }
}

pub trait PlcDirectoryPort: Send + Sync {
    fn submit_operation(
        &self,
        did: &Did,
        operation: &SignedPlcOperation,
    ) -> Result<String, IdentityFailure>;
    fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure>;
    fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure>;
}

pub struct TransportPlcDirectoryPort {
    base_url: String,
    transport: Arc<Mutex<dyn PlcDirectoryTransport + Send>>,
}

impl TransportPlcDirectoryPort {
    pub fn new(
        base_url: impl Into<String>,
        transport: Arc<Mutex<dyn PlcDirectoryTransport + Send>>,
    ) -> Result<Self, IdentityFailure> {
        let base_url = base_url.into();
        let url = url::Url::parse(&base_url).map_err(|error| {
            IdentityFailure::new(
                IdentityFailureKind::Plc,
                "configure_plc_directory",
                "pds",
                "directory",
                "invalid directory URL",
            )
            .with_source(error)
        })?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(IdentityFailure::new(
                IdentityFailureKind::Plc,
                "configure_plc_directory",
                "pds",
                "directory",
                "origin-only directory URL required",
            ));
        }
        Ok(Self {
            base_url,
            transport,
        })
    }

    fn lock(
        &self,
    ) -> Result<
        std::sync::MutexGuard<'_, dyn PlcDirectoryTransport + Send + 'static>,
        IdentityFailure,
    > {
        match self.transport.lock() {
            Ok(guard) => Ok(guard),
            Err(poisoned) => {
                drop(poisoned);
                Err(IdentityFailure::new(
                    IdentityFailureKind::Network,
                    "access_plc_directory",
                    &self.base_url,
                    "transport",
                    "transport mutex poisoned",
                ))
            }
        }
    }
}

impl PlcDirectoryPort for TransportPlcDirectoryPort {
    fn submit_operation(
        &self,
        did: &Did,
        operation: &SignedPlcOperation,
    ) -> Result<String, IdentityFailure> {
        let request = build_post_request(&self.base_url, did, operation)?;
        self.lock()?.submit(&request)?.into_receipt(&request)?;
        let digest = neco_sha2::Sha256::digest(request.body()).map_err(|cause| {
            IdentityFailure::new(
                IdentityFailureKind::Plc,
                "submit_plc_operation",
                &self.base_url,
                did.as_str(),
                "request digest failed",
            )
            .with_hash(neco_atproto_identity::IdentityHashFailure::Digest(cause))
        })?;
        Ok(crate::core::hex_lower(&digest))
    }

    fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
        let raw = self.lock()?.fetch_audit_log(&self.base_url, did)?;
        AuditLog::decode(did.clone(), &raw, &self.base_url)?.verify()
    }

    #[deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure> {
        let raw = match self.lock()?.fetch_audit_log(&self.base_url, did) {
            Ok(raw) => raw,
            Err(err) => {
                let is_404 = matches!(
                    err.network_outcome_cause(),
                    Some(neco_atproto_xrpc::transport::NetworkOutcome::Response { response, .. })
                    if response.status.to_u64() == Some(404)
                );
                if is_404 {
                    return Ok(Vec::new());
                }
                return Err(err);
            }
        };
        let log = AuditLog::decode(did.clone(), &raw, &self.base_url)?;
        Ok(log
            .entries()
            .iter()
            .map(|entry| entry.cid().as_str().to_owned())
            .collect())
    }
}

pub fn validate_plc_post_request(request: &PlcPostRequest) -> Result<(), IdentityFailure> {
    if request.content_type() != "application/json"
        || !request.url().starts_with("http")
        || request.body().is_empty()
    {
        return Err(IdentityFailure::new(
            IdentityFailureKind::MalformedResponse,
            "validate_plc_post",
            request.url(),
            "request",
            "invalid PLC POST request",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_xrpc::transport::RawHttpResponse;

    fn rejected_with_status(status: u64) -> IdentityFailure {
        IdentityFailure::new(
            IdentityFailureKind::DirectoryRejected,
            "verify_plc_receipt",
            "https://plc.example/did:plc:test",
            "status",
            "directory response is not 2xx",
        )
        .with_http(RawHttpResponse {
            status: status.into(),
            headers: Vec::new(),
            body: b"{\"message\":\"rejected\"}".to_vec(),
        })
    }

    #[test]
    fn submission_failure_splits_permanent_from_transient() {
        for status in [400u64, 403, 404, 409, 422] {
            assert_eq!(
                classify_submission_failure(&rejected_with_status(status)),
                SubmissionOutcome::Permanent {
                    status: status as u16
                },
                "status {status} must be permanent"
            );
        }

        for status in [408, 429, 500, 502, 503, 504] {
            assert_eq!(
                classify_submission_failure(&rejected_with_status(status)),
                SubmissionOutcome::Transient,
                "status {status} must be transient"
            );
        }

        for kind in [
            IdentityFailureKind::Network,
            IdentityFailureKind::MalformedResponse,
            IdentityFailureKind::DidNotFound,
            IdentityFailureKind::Plc,
        ] {
            let err = IdentityFailure::new(kind, "submit", "https://plc.example", "req", "failed");
            assert_eq!(
                classify_submission_failure(&err),
                SubmissionOutcome::Transient
            );
        }
    }
}
