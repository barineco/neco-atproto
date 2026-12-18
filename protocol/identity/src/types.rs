use crate::did_key::ParsedDidKey;
use crate::failure::IdentityFailure;
use neco_atproto_core::{Did, Handle};
use necoherence::exact_json::JsonValue;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Fixture,
    Network,
    Plc,
}

#[derive(Debug, Clone)]
pub struct DidDocument {
    pub(crate) id: Did,
    pub(crate) raw: JsonValue,
    pub(crate) origin: String,
    pub(crate) source: SourceKind,
    pub(crate) claimed_handle: Option<Handle>,
    pub(crate) pds_endpoint: Result<Option<String>, IdentityFailure>,
    pub(crate) signing_key: Result<Option<ParsedDidKey>, IdentityFailure>,
}

impl DidDocument {
    pub fn id(&self) -> &Did {
        &self.id
    }
    pub fn raw(&self) -> &JsonValue {
        &self.raw
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn source_kind(&self) -> SourceKind {
        self.source
    }
    pub fn claimed_handle(&self) -> Option<&Handle> {
        self.claimed_handle.as_ref()
    }
    pub fn pds_endpoint(&self) -> Result<Option<&str>, &IdentityFailure> {
        self.pds_endpoint.as_ref().map(|v| v.as_deref())
    }
    pub fn signing_key(&self) -> Result<Option<&ParsedDidKey>, &IdentityFailure> {
        self.signing_key.as_ref().map(|v| v.as_ref())
    }
}

#[derive(Debug, Clone)]
pub enum HandleStatus {
    Verified(Handle),
    Invalid {
        claimed: Option<Handle>,
        cause: IdentityFailure,
    },
}

#[derive(Debug, Clone)]
pub struct IdentityInfo {
    pub(crate) did_doc: DidDocument,
    pub(crate) handle_status: HandleStatus,
}

impl IdentityInfo {
    pub fn did(&self) -> &Did {
        self.did_doc.id()
    }
    pub fn document(&self) -> &DidDocument {
        &self.did_doc
    }
    pub fn handle_status(&self) -> &HandleStatus {
        &self.handle_status
    }
}
