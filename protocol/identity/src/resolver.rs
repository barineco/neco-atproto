use crate::document::decode_did_document;
use crate::failure::{IdentityFailure, IdentityFailureKind, Witness};
use crate::types::{DidDocument, HandleStatus, IdentityInfo, SourceKind};
use neco_atproto_core::{AtIdentifier, Did, Handle};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolutionEnvironment {
    Public,
    Development,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionObservation {
    operation: String,
    origin: String,
    raw: Vec<u8>,
    source: SourceKind,
}

impl ResolutionObservation {
    pub fn new(
        operation: impl Into<String>,
        origin: impl Into<String>,
        raw: Vec<u8>,
        source: SourceKind,
    ) -> Self {
        Self {
            operation: operation.into(),
            origin: origin.into(),
            raw,
            source,
        }
    }
    pub fn operation(&self) -> &str {
        &self.operation
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
    pub fn source_kind(&self) -> SourceKind {
        self.source
    }
}

pub trait IdentityTransport {
    fn resolve_handle(&mut self, handle: &Handle)
        -> Result<ResolutionObservation, IdentityFailure>;
    fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure>;
}

pub trait IdentityResolver {
    fn resolve_handle(&mut self, handle: &Handle) -> Result<Did, IdentityFailure>;
    fn resolve_did(&mut self, did: &Did) -> Result<DidDocument, IdentityFailure>;
    fn resolve_identity(
        &mut self,
        identifier: &AtIdentifier,
    ) -> Result<IdentityInfo, IdentityFailure>;
}

pub struct ResolvingIdentity<T> {
    transport: T,
    environment: ResolutionEnvironment,
}
impl<T> ResolvingIdentity<T> {
    pub fn new(transport: T, environment: ResolutionEnvironment) -> Self {
        Self {
            transport,
            environment,
        }
    }
    pub fn transport(&self) -> &T {
        &self.transport
    }
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }
}

impl<T: IdentityTransport> ResolvingIdentity<T> {
    fn handle_status(&mut self, doc: &DidDocument) -> HandleStatus {
        let claimed = doc.claimed_handle().cloned();
        let result = claimed
            .as_ref()
            .ok_or_else(|| {
                IdentityFailure::new(
                    IdentityFailureKind::HandleNotVerified,
                    "verify_handle",
                    doc.origin(),
                    "alsoKnownAs",
                    "no valid handle claim",
                )
            })
            .and_then(|handle| {
                let backlink = self.resolve_handle(handle)?;
                if &backlink == doc.id() {
                    Ok(handle.clone())
                } else {
                    Err(IdentityFailure::new(
                        IdentityFailureKind::HandleNotVerified,
                        "verify_handle",
                        doc.origin(),
                        "alsoKnownAs",
                        "backlink DID differs from document DID",
                    )
                    .with_witness(Witness::Did(backlink)))
                }
            });
        match result {
            Ok(handle) => HandleStatus::Verified(handle),
            Err(cause) => HandleStatus::Invalid { claimed, cause },
        }
    }
}

impl<T: IdentityTransport> IdentityResolver for ResolvingIdentity<T> {
    fn resolve_handle(&mut self, handle: &Handle) -> Result<Did, IdentityFailure> {
        validate_handle_environment(handle, self.environment)?;
        let observation = self.transport.resolve_handle(handle)?;
        let fail = |condition| {
            IdentityFailure::new(
                IdentityFailureKind::MalformedResponse,
                observation.operation(),
                observation.origin(),
                "did",
                condition,
            )
            .with_raw(observation.raw().to_vec())
        };
        let value: serde_json::Value = serde_json::from_slice(observation.raw())
            .map_err(|e| fail("malformed JSON").with_source(e))?;
        let did = value
            .get("did")
            .and_then(|v| v.as_str())
            .ok_or_else(|| fail("DID missing"))?;
        Did::new(did).map_err(|e| fail("invalid DID syntax").with_source(e))
    }
    fn resolve_did(&mut self, did: &Did) -> Result<DidDocument, IdentityFailure> {
        validate_account_did(did, self.environment)?;
        let observation = self.transport.resolve_did(did)?;
        decode_did_document(
            did,
            observation.raw(),
            observation.origin(),
            observation.source_kind(),
        )
    }
    fn resolve_identity(
        &mut self,
        identifier: &AtIdentifier,
    ) -> Result<IdentityInfo, IdentityFailure> {
        let identity_failure = |cause: IdentityFailure| match identifier {
            AtIdentifier::Did(_) => cause,
            AtIdentifier::Handle(handle) => IdentityFailure::new(
                IdentityFailureKind::HandleNotVerified,
                "resolve_identity",
                cause.origin(),
                "handle",
                "requested handle resolution did not establish an identity",
            )
            .with_witness(Witness::Handle(handle.clone()))
            .with_cause(cause),
        };
        let did = match identifier {
            AtIdentifier::Did(did) => did.clone(),
            AtIdentifier::Handle(handle) => {
                self.resolve_handle(handle).map_err(identity_failure)?
            }
        };
        let doc = self.resolve_did(&did).map_err(identity_failure)?;
        let status = self.handle_status(&doc);
        if let AtIdentifier::Handle(requested) = identifier {
            match &status {
                HandleStatus::Verified(handle) if handle == requested => {}
                HandleStatus::Verified(handle) => {
                    return Err(IdentityFailure::new(
                        IdentityFailureKind::HandleNotVerified,
                        "resolve_identity",
                        doc.origin(),
                        "alsoKnownAs",
                        "verified claim differs from requested handle",
                    )
                    .with_witness(Witness::Handle(handle.clone())))
                }
                HandleStatus::Invalid { cause, .. } => {
                    return Err(IdentityFailure::new(
                        IdentityFailureKind::HandleNotVerified,
                        "resolve_identity",
                        doc.origin(),
                        "alsoKnownAs",
                        "requested handle was not verified",
                    )
                    .with_cause(cause.clone()))
                }
            }
        }
        Ok(IdentityInfo {
            did_doc: doc,
            handle_status: status,
        })
    }
}

fn validate_handle_environment(
    handle: &Handle,
    environment: ResolutionEnvironment,
) -> Result<(), IdentityFailure> {
    let Some(tld) = handle.as_str().rsplit('.').next() else {
        return Err(IdentityFailure::new(
            IdentityFailureKind::ResolutionFailure,
            "resolve_handle",
            "supplied handle",
            "TLD",
            "handle TLD missing",
        )
        .with_witness(Witness::Handle(handle.clone())));
    };
    let reserved = [
        "alt",
        "arpa",
        "example",
        "internal",
        "invalid",
        "local",
        "localhost",
        "onion",
        "test",
    ];
    if reserved.contains(&tld)
        && !(environment == ResolutionEnvironment::Development && tld == "test")
    {
        return Err(IdentityFailure::new(
            IdentityFailureKind::ResolutionFailure,
            "resolve_handle",
            "supplied handle",
            "TLD",
            "reserved TLD in resolution environment",
        )
        .with_witness(Witness::RejectedInput(tld.to_owned())));
    }
    Ok(())
}

pub fn validate_account_did(
    did: &Did,
    environment: ResolutionEnvironment,
) -> Result<(), IdentityFailure> {
    let fail = |kind, condition| {
        IdentityFailure::new(kind, "resolve_did", "supplied DID", "method", condition)
            .with_witness(Witness::Did(did.clone()))
    };
    let Some((_, rest)) = did.as_str().split_once("did:") else {
        return Err(fail(
            IdentityFailureKind::InvalidSyntax,
            "DID must start with did:",
        ));
    };
    let Some((method, identifier)) = rest.split_once(':') else {
        return Err(fail(
            IdentityFailureKind::InvalidSyntax,
            "DID method separator missing",
        ));
    };
    match method {
        "plc" => {
            if identifier.len() != 24
                || !identifier
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
            {
                return Err(fail(
                    IdentityFailureKind::ResolutionFailure,
                    "invalid did:plc identifier",
                ));
            }
        }
        "web" => {
            if identifier.contains(':') {
                return Err(fail(
                    IdentityFailureKind::UnsupportedMethod,
                    "did:web paths are unsupported",
                ));
            }
            let decoded = decode_method_identifier(identifier).ok_or_else(|| {
                fail(
                    IdentityFailureKind::ResolutionFailure,
                    "invalid did:web percent encoding",
                )
            })?;
            if !decoded
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-:".contains(&b))
            {
                return Err(fail(
                    IdentityFailureKind::ResolutionFailure,
                    "invalid did:web hostname spelling",
                ));
            }
            let url = url::Url::parse(&format!("https://{decoded}")).map_err(|e| {
                fail(
                    IdentityFailureKind::ResolutionFailure,
                    "invalid did:web hostname",
                )
                .with_source(e)
            })?;
            let Some(host) = url.host_str() else {
                return Err(fail(
                    IdentityFailureKind::ResolutionFailure,
                    "hostname-only did:web required",
                ));
            };
            if url.username() != "" || url.password().is_some() || url.path() != "/" {
                return Err(fail(
                    IdentityFailureKind::ResolutionFailure,
                    "hostname-only did:web required",
                ));
            }
            if host == "localhost" {
                if environment != ResolutionEnvironment::Development {
                    return Err(fail(
                        IdentityFailureKind::ResolutionFailure,
                        "localhost requires development environment",
                    ));
                }
            } else {
                if url.port().is_some() || decoded.contains(':') {
                    return Err(fail(
                        IdentityFailureKind::ResolutionFailure,
                        "encoded port requires development localhost",
                    ));
                }
                let handle = Handle::new(host).map_err(|e| {
                    fail(
                        IdentityFailureKind::ResolutionFailure,
                        "invalid did:web hostname",
                    )
                    .with_source(e)
                })?;
                validate_handle_environment(&handle, environment)?;
            }
        }
        _ => {
            return Err(fail(
                IdentityFailureKind::UnsupportedMethod,
                "unsupported account DID method",
            ))
        }
    }
    Ok(())
}

pub(crate) fn decode_method_identifier(identifier: &str) -> Option<String> {
    let mut decoded = Vec::new();
    let mut bytes = identifier.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            decoded.push((high * 16 + low) as u8);
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded).ok()
}
