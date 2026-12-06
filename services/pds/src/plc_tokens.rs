use neco_atproto_core::Did;
use neco_atproto_server_core::context::{PdsContextError, ServerFailure};

use crate::account::EmailTokenRecord;
use crate::repository_store::RepositoryStore;

pub(crate) struct PlcTokenStore {
    repository: RepositoryStore,
}

impl PlcTokenStore {
    pub(crate) fn new(repository: RepositoryStore) -> Self {
        Self { repository }
    }

    pub(crate) fn get(&self, did: &Did) -> Result<Option<EmailTokenRecord>, PdsContextError> {
        let persistent = self.repository.persistent().map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("PLC token state loading failed").with_source(cause),
            )
        })?;
        persistent
            .get_plc_operation_token(did.as_str())
            .map_err(|cause| {
                PdsContextError::Internal(
                    ServerFailure::new("PLC token reading failed").with_source(cause),
                )
            })
    }

    pub(crate) fn put(&mut self, record: EmailTokenRecord) -> Result<(), PdsContextError> {
        record.validate().map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("PLC token validation failed").with_source(cause),
            )
        })?;
        let persistent = self.repository.persistent().map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("PLC token state loading failed").with_source(cause),
            )
        })?;
        persistent
            .put_plc_operation_token(&record.did, &record)
            .map_err(|cause| {
                PdsContextError::Internal(
                    ServerFailure::new("PLC token persistence failed").with_source(cause),
                )
            })
    }
}
