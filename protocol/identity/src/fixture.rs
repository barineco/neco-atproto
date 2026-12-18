use crate::failure::{IdentityFailure, IdentityFailureKind, Witness};
use crate::resolver::{IdentityTransport, ResolutionObservation};
use neco_atproto_core::{Did, Handle};
use std::collections::BTreeMap;

pub struct FixtureIdentityTransport {
    handles: BTreeMap<String, Result<ResolutionObservation, IdentityFailure>>,
    dids: BTreeMap<String, Result<ResolutionObservation, IdentityFailure>>,
}

impl FixtureIdentityTransport {
    pub fn new(
        handles: BTreeMap<String, Result<ResolutionObservation, IdentityFailure>>,
        dids: BTreeMap<String, Result<ResolutionObservation, IdentityFailure>>,
    ) -> Self {
        Self { handles, dids }
    }
}

impl IdentityTransport for FixtureIdentityTransport {
    fn resolve_handle(
        &mut self,
        handle: &Handle,
    ) -> Result<ResolutionObservation, IdentityFailure> {
        match self.handles.get(handle.as_str()) {
            Some(result) => result.clone(),
            None => Err(IdentityFailure::new(
                IdentityFailureKind::HandleNotFound,
                "resolve_handle",
                "supplied fixture",
                "handle",
                "handle observation not supplied",
            )
            .with_witness(Witness::Handle(handle.clone()))),
        }
    }
    fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
        match self.dids.get(did.as_str()) {
            Some(result) => result.clone(),
            None => Err(IdentityFailure::new(
                IdentityFailureKind::DidNotFound,
                "resolve_did",
                "supplied fixture",
                "did",
                "DID observation not supplied",
            )
            .with_witness(Witness::Did(did.clone()))),
        }
    }
}
