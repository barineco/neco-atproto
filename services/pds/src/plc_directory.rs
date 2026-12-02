use std::sync::{Arc, Mutex};

use neco_atproto_core::Did;
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::plc::{AuditLog, SignedPlcOperation, VerifiedPlcState};
use neco_atproto_identity::plc_directory::{
    build_post_request, PlcDirectoryTransport, PlcPostRequest,
};

pub trait PlcDirectoryPort: Send + Sync {
    fn submit_operation(
        &self,
        did: &Did,
        operation: &SignedPlcOperation,
    ) -> Result<String, IdentityFailure>;
    fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure>;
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
            .with_witness(error.to_string())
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
        self.transport.lock().map_err(|_| {
            IdentityFailure::new(
                IdentityFailureKind::Network,
                "access_plc_directory",
                &self.base_url,
                "transport",
                "transport mutex poisoned",
            )
        })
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
