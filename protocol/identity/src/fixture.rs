use crate::failure::{IdentityFailure, IdentityFailureKind};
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
        self.handles
            .get(handle.as_str())
            .cloned()
            .unwrap_or_else(|| {
                Err(IdentityFailure::new(
                    IdentityFailureKind::HandleNotFound,
                    "resolve_handle",
                    "supplied fixture",
                    "handle",
                    "handle observation not supplied",
                )
                .with_witness(handle.as_str()))
            })
    }
    fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
        self.dids.get(did.as_str()).cloned().unwrap_or_else(|| {
            Err(IdentityFailure::new(
                IdentityFailureKind::DidNotFound,
                "resolve_did",
                "supplied fixture",
                "did",
                "DID observation not supplied",
            )
            .with_witness(did.as_str()))
        })
    }
}
