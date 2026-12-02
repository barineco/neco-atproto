use std::collections::BTreeMap;

use neco_atproto_core::Did;
use neco_atproto_server_core::context::{PdsContextError, ServerFailure};

use crate::account::EmailTokenRecord;
use crate::repository_store::RepositoryStore;

pub(crate) enum PlcTokenStore {
    Memory(BTreeMap<String, EmailTokenRecord>),
    File(RepositoryStore),
}

impl PlcTokenStore {
    pub(crate) fn new(repository: Option<RepositoryStore>) -> Self {
        match repository {
            Some(repository) => Self::File(repository),
            None => Self::Memory(BTreeMap::new()),
        }
    }

    pub(crate) fn get(&self, did: &Did) -> Result<Option<EmailTokenRecord>, PdsContextError> {
        match self {
            Self::Memory(tokens) => Ok(tokens.get(did.as_str()).cloned()),
            Self::File(repository) => {
                let persistent = repository.persistent().map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new("PLC token state loading failed").with_source(cause),
                    )
                })?;
                Ok(persistent
                    .state()
                    .plc_operation_tokens
                    .get(did.as_str())
                    .cloned())
            }
        }
    }

    pub(crate) fn put(&mut self, record: EmailTokenRecord) -> Result<(), PdsContextError> {
        record.validate().map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("PLC token validation failed").with_source(cause),
            )
        })?;
        match self {
            Self::Memory(tokens) => {
                tokens.insert(record.did.clone(), record);
                Ok(())
            }
            Self::File(repository) => {
                let mut persistent = repository.persistent().map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new("PLC token state loading failed").with_source(cause),
                    )
                })?;
                let mut next = persistent.state().clone();
                next.plc_operation_tokens.insert(record.did.clone(), record);
                persistent.replace(next).map_err(|cause| {
                    PdsContextError::Internal(
                        ServerFailure::new("PLC token persistence failed").with_source(cause),
                    )
                })
            }
        }
    }
}
