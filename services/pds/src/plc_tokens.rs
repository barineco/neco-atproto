use neco_atproto_core::Did;
use neco_atproto_server_core::context::{PdsContextError, ServerFailure};

use crate::account::EmailTokenRecord;
use crate::persistent_state::PersistenceFailure;
use crate::storage_ports::TABLE_PLC_OPERATION_TOKENS;
use crate::store_adapter::PdsStoreAdapter;
use crate::write_transaction::session::{
    decide_consume_plc_token, decide_put_plc_token, PlcTokenConsumeRefusal,
};
use crate::write_transaction::{Operation, Outcome, TransactionTarget};

pub(crate) fn get(
    store: &PdsStoreAdapter,
    did: &Did,
) -> Result<Option<EmailTokenRecord>, PdsContextError> {
    store
        .read(|view| {
            view.get_kv(TABLE_PLC_OPERATION_TOKENS, did.as_str())?
                .map(|bytes| {
                    serde_json::from_slice::<EmailTokenRecord>(&bytes).map_err(|err| {
                        PersistenceFailure::decode_with_source(
                            "decode plc operation token",
                            did.as_str(),
                            err,
                        )
                    })
                })
                .transpose()
        })
        .map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("get", "PLC token state loading failed").with_source(cause),
            )
        })?
        .map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("get", "PLC token reading failed").with_source(cause),
            )
        })
}

pub(crate) fn put(
    store: &PdsStoreAdapter,
    record: EmailTokenRecord,
) -> Result<(), PdsContextError> {
    record.validate().map_err(|cause| {
        PdsContextError::Internal(
            ServerFailure::new("put", "PLC token validation failed").with_source(cause),
        )
    })?;
    let did = Did::new(&record.did).map_err(|cause| {
        PdsContextError::Internal(
            ServerFailure::new("put", "PLC token DID is invalid").with_source(cause),
        )
    })?;
    store
        .transact(
            Operation::PlcOperationToken,
            TransactionTarget::Account(did),
            |view| decide_put_plc_token(view, &record),
        )
        .map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("put", "PLC token persistence failed").with_source(cause),
            )
        })?;
    Ok(())
}

pub(crate) fn consume(
    store: &PdsStoreAdapter,
    did: &Did,
    token_identity: &str,
    now: u64,
) -> Result<(), PdsContextError> {
    let outcome = store
        .transact(
            Operation::PlcOperationToken,
            TransactionTarget::Account(did.clone()),
            |view| decide_consume_plc_token(view, did.as_str(), token_identity, now),
        )
        .map_err(|cause| {
            PdsContextError::Internal(
                ServerFailure::new("consume", "PLC token persistence failed").with_source(cause),
            )
        })?;
    match outcome {
        Outcome::Admit(()) => Ok(()),
        Outcome::Refuse(PlcTokenConsumeRefusal::Invalid) => Err(PdsContextError::InvalidRequest(
            ServerFailure::new("consume", "Token is invalid"),
        )),
        Outcome::Refuse(PlcTokenConsumeRefusal::Expired) => Err(PdsContextError::InvalidRequest(
            ServerFailure::new("consume", "Token has expired"),
        )),
    }
}
