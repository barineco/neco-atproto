use neco_atproto_core::Did;
use neco_atproto_identity::plc::{SignedPlcOperation, VerifiedPlcState};
use neco_atproto_server_core::context::{PdsContextError, ServerFailure};

use crate::core::PdsCore;
use crate::persistent_state::PendingPlcUpdate;

#[derive(Debug)]
pub struct PlcUpdateRecoveryFailure {
    did: String,
    condition: &'static str,
    witness: Option<String>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl PlcUpdateRecoveryFailure {
    fn new(did: &str, condition: &'static str) -> Self {
        Self {
            did: did.to_owned(),
            condition,
            witness: None,
            source: None,
        }
    }

    fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    fn with_witness(mut self, witness: impl Into<String>) -> Self {
        self.witness = Some(witness.into());
        self
    }

    pub fn did(&self) -> &str {
        &self.did
    }
    pub fn condition(&self) -> &str {
        self.condition
    }
}

impl std::fmt::Display for PlcUpdateRecoveryFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} for {}", self.condition, self.did)?;
        if let Some(witness) = &self.witness {
            write!(formatter, ": {witness}")?;
        }
        Ok(())
    }
}

impl std::error::Error for PlcUpdateRecoveryFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|source| source as _)
    }
}

pub(crate) fn prepare_pending_update(
    core: &PdsCore,
    did: &Did,
    previous: &VerifiedPlcState,
    operation: &SignedPlcOperation,
) -> Result<(), PdsContextError> {
    let persistent = core.repository_store.persistent().map_err(|cause| {
        PdsContextError::Internal(
            ServerFailure::new("PLC update intent loading failed")
                .with_subject(did.as_str())
                .with_source(cause),
        )
    })?;
    if persistent
        .get_pending_plc_update(did.as_str())
        .map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("PLC update intent reading failed")
                    .with_subject(did.as_str())
                    .with_source(cause),
            )
        })?
        .is_some()
    {
        return Err(PdsContextError::Unavailable(
            ServerFailure::new("PLC update awaits recovery").with_subject(did.as_str()),
        ));
    }
    let pending = PendingPlcUpdate {
        did: did.as_str().to_owned(),
        operation: operation.raw().clone(),
        cid: operation.cid().as_str().to_owned(),
        previous_cid: previous.cid().as_str().to_owned(),
    };
    persistent
        .put_pending_plc_update(&pending)
        .map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("PLC update intent persistence failed")
                    .with_subject(did.as_str())
                    .with_source(cause),
            )
        })
}

pub(crate) fn recover_pending_updates(core: &mut PdsCore) -> Result<(), PlcUpdateRecoveryFailure> {
    let store = core.repository_store.clone();
    let pending_updates = store
        .persistent()
        .map_err(|cause| {
            PlcUpdateRecoveryFailure::new(
                "pending update inventory",
                "PLC update intents could not be loaded",
            )
            .with_source(cause)
        })?
        .all_pending_plc_updates()
        .map_err(|cause| {
            PlcUpdateRecoveryFailure::new(
                "pending update inventory",
                "PLC update intents could not be read",
            )
            .with_source(cause)
        })?;
    for pending in pending_updates.values() {
        let fail = |condition| PlcUpdateRecoveryFailure::new(&pending.did, condition);
        let did = Did::new(&pending.did)
            .map_err(|cause| fail("pending PLC update DID is invalid").with_source(cause))?;
        let directory = core
            .plc_directory
            .as_ref()
            .ok_or_else(|| fail("PLC directory is unavailable"))?;
        let current = directory.current_state(&did).map_err(|cause| {
            fail("PLC directory state could not be verified")
                .with_witness(cause.condition())
                .with_source(cause)
        })?;
        if current.did() != &did {
            return Err(
                fail("PLC directory returned a different DID").with_witness(current.did().as_str())
            );
        }
        if current.cid().as_str() == pending.cid {
            if current.operation().raw() != &pending.operation {
                return Err(fail("accepted PLC operation differs from pending update"));
            }
            let digest = crate::content_hash::sha256_hex(current.operation().canonical_bytes())
                .map_err(|cause| fail("accepted PLC operation digest failed").with_source(cause))?;
            crate::hosting_routes::publish_plc_identity(core, &did, &current, &digest).map_err(
                |cause| fail("accepted PLC update could not be published").with_source(cause),
            )?;
        } else if current.cid().as_str() == pending.previous_cid {
            let operation = SignedPlcOperation::decode_update(
                pending.operation.clone(),
                &current,
                "pending PLC update",
            )
            .map_err(|cause| {
                fail("pending PLC update verification failed")
                    .with_witness(cause.condition())
                    .with_source(cause)
            })?;
            if operation.cid().as_str() != pending.cid {
                return Err(fail(
                    "pending PLC operation CID differs from signed operation",
                ));
            }
            let persistent = store
                .persistent()
                .map_err(|cause| fail("PLC update intent loading failed").with_source(cause))?;
            persistent
                .delete_pending_plc_update(&pending.did)
                .map_err(|cause| {
                    fail("unaccepted PLC update could not be cleared").with_source(cause)
                })?;
        } else {
            return Err(
                fail("PLC update recovery found an unexpected directory CID").with_witness(
                    format!(
                        "expected {} or {}, observed {}",
                        pending.cid,
                        pending.previous_cid,
                        current.cid().as_str(),
                    ),
                ),
            );
        }
    }
    Ok(())
}
