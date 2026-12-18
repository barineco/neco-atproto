use crate::failure::{IdentityFailure, IdentityFailureKind, Witness};
use crate::resolver::{decode_method_identifier, IdentityTransport, ResolutionObservation};
use crate::types::SourceKind;
use neco_atproto_core::{Did, Handle, Nsid};
use neco_atproto_xrpc::network::absolute_target;
use neco_atproto_xrpc::transport::{HttpWireInstruction, NetworkOutcome, RawHeaderField};
use neco_atproto_xrpc::{
    execute_xrpc, OperationExecutor, QueryValue, XrpcBody, XrpcFailure, XrpcFailureKind,
    XrpcMethod, XrpcRequest,
};

pub const IDENTITY_HTTP_BODY_LIMITS: (u16, u16) = (4096, 8192);

pub struct StandardIdentityTransport<E> {
    handles: E,
    plc: E,
    web: fn(&str) -> E,
}

impl<E> StandardIdentityTransport<E> {
    pub fn new(handles: E, plc: E, web: fn(&str) -> E) -> Self {
        Self { handles, plc, web }
    }
}

fn retrieve<E: OperationExecutor>(
    executor: &mut E,
    did: &Did,
    path: &str,
) -> Result<ResolutionObservation, IdentityFailure> {
    let operation = "resolve_did";
    let failure = |kind, condition| {
        IdentityFailure::new(kind, operation, executor.endpoint(), "did", condition)
            .with_witness(Witness::Did(did.clone()))
    };
    let target = absolute_target(executor.endpoint(), path)
        .ok_or_else(|| failure(IdentityFailureKind::InvalidSyntax, "HTTP origin required"))?;
    let instruction = HttpWireInstruction {
        method: "GET".into(),
        target: target.clone(),
        headers: vec![RawHeaderField {
            name: "Accept".into(),
            value: b"application/did+ld+json,application/json".to_vec(),
        }],
        body: vec![],
    };
    let execution = executor.execute(operation, instruction).map_err(|cause| {
        IdentityFailure::new(
            IdentityFailureKind::Network,
            operation,
            &target,
            "network",
            "DID document network reducer failed",
        )
        .with_network_execution(cause)
    })?;
    match execution.terminal.outcome {
        NetworkOutcome::Response { response, .. } => {
            let status = response.status.to_u64();
            let body: Vec<u8> = response.body.clone();
            match status {
                Some(200..=299) => Ok(ResolutionObservation::new(
                    operation,
                    target,
                    body,
                    SourceKind::Network,
                )),
                _ => Err(IdentityFailure::new(
                    if status == Some(404) {
                        IdentityFailureKind::DidNotFound
                    } else {
                        IdentityFailureKind::ResolutionFailure
                    },
                    operation,
                    target,
                    "status",
                    "DID document HTTP response was unsuccessful",
                )
                .with_raw(body)
                .with_http(response)),
            }
        }
        outcome => Err(IdentityFailure::new(
            IdentityFailureKind::Network,
            operation,
            target,
            "network",
            "DID document network outcome did not return a response",
        )
        .with_network_outcome(outcome)),
    }
}

impl<E: OperationExecutor> IdentityTransport for StandardIdentityTransport<E> {
    fn resolve_handle(
        &mut self,
        handle: &Handle,
    ) -> Result<ResolutionObservation, IdentityFailure> {
        let operation = "com.atproto.identity.resolveHandle";
        let fail = |cause: XrpcFailure| {
            let kind = match cause.remote_error().map(|v| v.0) {
                Some("HandleNotFound") => IdentityFailureKind::HandleNotFound,
                _ if cause.kind() == XrpcFailureKind::Transport => IdentityFailureKind::Network,
                _ => IdentityFailureKind::MalformedResponse,
            };
            IdentityFailure::new(
                kind,
                operation,
                cause.origin(),
                "handle",
                "hosted handle resolution failed",
            )
            .with_xrpc(cause)
        };
        let nsid = Nsid::new(operation).map_err(|cause| {
            IdentityFailure::new(
                IdentityFailureKind::InvalidSyntax,
                operation,
                "handle transport",
                "operation",
                "invalid operation NSID",
            )
            .with_source(cause)
        })?;
        let request = XrpcRequest::new(
            nsid,
            XrpcMethod::Query,
            vec![("handle".into(), QueryValue::String(handle.as_str().into()))],
            XrpcBody::Absent,
            vec![],
        )
        .map_err(fail)?;
        let response = execute_xrpc(&mut self.handles, &request).map_err(fail)?;
        response.decode_json::<serde_json::Value>().map_err(fail)?;
        Ok(ResolutionObservation::new(
            operation,
            response.origin(),
            response.body().to_vec(),
            SourceKind::Network,
        ))
    }

    fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
        let fail = |condition| {
            IdentityFailure::new(
                IdentityFailureKind::UnsupportedMethod,
                "resolve_did",
                "supplied DID",
                "method",
                condition,
            )
            .with_witness(Witness::Did(did.clone()))
        };
        if did.as_str().starts_with("did:plc:") {
            let mut encoded = String::new();
            for byte in did.as_str().bytes() {
                if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                    encoded.push(char::from(byte));
                } else {
                    encoded.push_str(&format!("%{byte:02X}"));
                }
            }
            retrieve(&mut self.plc, did, &format!("/{encoded}"))
        } else if let Some(identifier) = did.as_str().strip_prefix("did:web:") {
            if identifier.contains(':') {
                return Err(fail("did:web paths are unsupported"));
            }
            let host = decode_method_identifier(identifier).ok_or_else(|| {
                IdentityFailure::new(
                    IdentityFailureKind::InvalidSyntax,
                    "resolve_did",
                    "supplied DID",
                    "identifier",
                    "invalid did:web percent encoding",
                )
                .with_witness(Witness::Did(did.clone()))
            })?;
            retrieve(&mut (self.web)(&host), did, "/.well-known/did.json")
        } else {
            Err(fail("unsupported account DID method"))
        }
    }
}
