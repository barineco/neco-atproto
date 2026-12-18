use crate::failure::{IdentityFailure, IdentityFailureKind};
use crate::plc::SignedPlcOperation;
use neco_atproto_core::{Cid, Did};
use neco_atproto_xrpc::transport::{
    HttpWireInstruction, NetworkOutcome, RawHeaderField, RawHttpResponse,
};
use neco_atproto_xrpc::OperationExecutor;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlcPostRequest {
    url: String,
    did: Did,
    cid: Cid,
    body: Vec<u8>,
}
impl PlcPostRequest {
    pub fn url(&self) -> &str {
        &self.url
    }
    pub fn did(&self) -> &Did {
        &self.did
    }
    pub fn cid(&self) -> &Cid {
        &self.cid
    }
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    pub fn content_type(&self) -> &'static str {
        "application/json"
    }
}

pub fn build_post_request(
    directory_base: &str,
    did: &Did,
    operation: &SignedPlcOperation,
) -> Result<PlcPostRequest, IdentityFailure> {
    let base = url::Url::parse(directory_base).map_err(|e| {
        IdentityFailure::new(
            IdentityFailureKind::Plc,
            "build_plc_post",
            "directory-input",
            "directory",
            "invalid directory URL",
        )
        .with_source(e)
    })?;
    let origin = if base.host_str().is_some() {
        base.origin().ascii_serialization()
    } else {
        "directory-input".to_owned()
    };
    let fail = |condition| {
        IdentityFailure::new(
            IdentityFailureKind::Plc,
            "build_plc_post",
            &origin,
            "directory",
            condition,
        )
    };
    if operation
        .genesis_did()
        .is_some_and(|genesis_did| genesis_did != did)
    {
        return Err(fail("genesis DID differs from requested DID"));
    }
    if operation.genesis_did().is_some()
        && match operation.raw() {
            necoherence::exact_json::JsonValue::Obj(members) => members
                .iter()
                .find(|(k, _)| k == "type")
                .and_then(|(_, v)| match v {
                    necoherence::exact_json::JsonValue::Str(s) => Some(s.as_str()),
                    _ => None,
                }),
            _ => None,
        } != Some("plc_operation")
    {
        return Err(fail(
            "new directory submission requires current genesis schema",
        ));
    }
    if !matches!(base.scheme(), "http" | "https")
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
        || base.path() != "/"
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err(fail("origin-only directory URL required"));
    }
    let body = necoherence::semantic_codegen_runtime::encode_json(operation.raw())
        .map(String::into_bytes)
        .map_err(|e| fail("JSON encoding failed").with_source(e))?;
    Ok(PlcPostRequest {
        url: format!("{}/{}", base.origin().ascii_serialization(), did.as_str()),
        did: did.clone(),
        cid: operation.cid().clone(),
        body,
    })
}

#[derive(Clone, PartialEq, Eq)]
pub struct PlcSubmissionObservation {
    did: Did,
    cid: Cid,
    origin: String,
    status: u16,
    raw: RawHttpResponse,
}
impl PlcSubmissionObservation {
    pub fn from_response(
        request: &PlcPostRequest,
        raw: RawHttpResponse,
        origin: impl Into<String>,
    ) -> Result<Self, IdentityFailure> {
        let origin = origin.into();
        let status = raw
            .status
            .to_u64()
            .and_then(|v| {
                if v <= u64::from(u16::MAX) {
                    Some(v as u16)
                } else {
                    None
                }
            })
            .ok_or_else(|| {
                IdentityFailure::new(
                    IdentityFailureKind::MalformedResponse,
                    "decode_plc_submission",
                    &origin,
                    "status",
                    "HTTP status out of range",
                )
            })?;
        if !(100..=599).contains(&status) {
            return Err(IdentityFailure::new(
                IdentityFailureKind::MalformedResponse,
                "decode_plc_submission",
                &origin,
                "response",
                "invalid HTTP observation",
            ));
        }
        Ok(Self {
            did: request.did.clone(),
            cid: request.cid.clone(),
            origin,
            status,
            raw,
        })
    }
    pub fn submitted_did(&self) -> &Did {
        &self.did
    }
    pub fn submitted_cid(&self) -> &Cid {
        &self.cid
    }
    pub fn status(&self) -> u16 {
        self.status
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn observation(&self) -> &RawHttpResponse {
        &self.raw
    }
    pub fn into_receipt(
        self,
        request: &PlcPostRequest,
    ) -> Result<PlcDirectoryReceipt, IdentityFailure> {
        if self.did != request.did || self.cid != request.cid {
            return Err(IdentityFailure::new(
                IdentityFailureKind::MalformedResponse,
                "verify_plc_receipt",
                &self.origin,
                "submitted DID/CID",
                "receipt does not correspond to request",
            ));
        }
        if !(200..300).contains(&self.status) {
            return Err(IdentityFailure::new(
                IdentityFailureKind::DirectoryRejected,
                "verify_plc_receipt",
                &self.origin,
                "status",
                "directory response is not 2xx",
            )
            .with_http(self.raw));
        }
        Ok(PlcDirectoryReceipt { observation: self })
    }
}
impl std::fmt::Debug for PlcSubmissionObservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlcSubmissionObservation")
            .field("did", &self.did)
            .field("cid", &self.cid)
            .field("origin", &self.origin)
            .field("status", &self.status)
            .field(
                "header_names",
                &self.raw.headers.iter().map(|h| &h.name).collect::<Vec<_>>(),
            )
            .field("body_length", &self.raw.body.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlcDirectoryReceipt {
    observation: PlcSubmissionObservation,
}
impl PlcDirectoryReceipt {
    pub fn observation(&self) -> &PlcSubmissionObservation {
        &self.observation
    }
}

pub trait PlcDirectoryTransport {
    fn fetch_audit_log(&mut self, directory: &str, did: &Did) -> Result<Vec<u8>, IdentityFailure>;
    fn submit(
        &mut self,
        request: &PlcPostRequest,
    ) -> Result<PlcSubmissionObservation, IdentityFailure>;
}

pub struct HttpPlcDirectoryTransport<E> {
    executor: E,
}
impl<E> HttpPlcDirectoryTransport<E> {
    pub fn new(executor: E) -> Self {
        Self { executor }
    }
}
impl<E: OperationExecutor> PlcDirectoryTransport for HttpPlcDirectoryTransport<E> {
    fn fetch_audit_log(&mut self, directory: &str, did: &Did) -> Result<Vec<u8>, IdentityFailure> {
        let target = format!(
            "{}/{}/log/audit",
            directory.trim_end_matches('/'),
            did.as_str()
        );
        let fail = |condition| {
            IdentityFailure::new(
                IdentityFailureKind::Network,
                "fetch_plc_audit",
                &target,
                "response",
                condition,
            )
        };
        let instruction = HttpWireInstruction {
            method: "GET".to_owned(),
            target: target.clone(),
            headers: vec![],
            body: vec![],
        };
        let execution = self
            .executor
            .execute("plc.audit", instruction)
            .map_err(|cause| {
                fail("directory network reducer failed").with_network_execution(cause)
            })?;
        match execution.terminal.outcome {
            NetworkOutcome::Response { response, .. } if response.status.to_u64() == Some(200) => {
                Ok(response.body)
            }
            outcome => Err(fail("directory audit request failed").with_network_outcome(outcome)),
        }
    }
    fn submit(
        &mut self,
        request: &PlcPostRequest,
    ) -> Result<PlcSubmissionObservation, IdentityFailure> {
        let instruction = HttpWireInstruction {
            method: "POST".to_owned(),
            target: request.url.clone(),
            headers: vec![RawHeaderField {
                name: "Content-Type".to_owned(),
                value: b"application/json".to_vec(),
            }],
            body: request.body.clone(),
        };
        let execution = self
            .executor
            .execute("plc.submit", instruction)
            .map_err(|cause| {
                IdentityFailure::new(
                    IdentityFailureKind::Network,
                    "submit_plc_operation",
                    &request.url,
                    "network",
                    "directory network reducer failed",
                )
                .with_network_execution(cause)
            })?;
        match execution.terminal.outcome {
            NetworkOutcome::Response { response, .. } => {
                PlcSubmissionObservation::from_response(request, response, &request.url)
            }
            outcome => Err(IdentityFailure::new(
                IdentityFailureKind::Network,
                "submit_plc_operation",
                &request.url,
                "network",
                "directory network outcome did not return a response",
            )
            .with_network_outcome(outcome)),
        }
    }
}
