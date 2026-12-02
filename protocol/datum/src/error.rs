use neco_atproto_repo::mst::MstError;
use neco_cid::CidError;
use neco_ecc::RsError;
use std::fmt;

#[derive(Debug)]
pub enum DatumError {
    Mst(MstError),
    BlockStore(String),
    BlockStoreCause(Box<neco_atproto_repo::blockstore::BlockStoreError>),
    Cid(String),
    CoreCid(neco_atproto_core::CidError),
    InvalidArgument(String),
    ParityRecoveryFailed(String),
    Poisoned(String),
    ReedSolomon(String),
    Unsupported(String),
    Snapshot(crate::snapshot::SnapshotCondition),
    CidBridge(neco_atproto_repo::CidBridgeError),
    CommitEncode(Box<neco_atproto_repo::CommitEncodeError>),
    MissingBlock(neco_atproto_core::Cid),
    Schema {
        operation: &'static str,
        identity: crate::snapshot::SchemaIdentity,
        path: String,
        cid: neco_atproto_core::Cid,
        cause: Box<DatumError>,
    },
}

impl fmt::Display for DatumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mst(e) => write!(f, "MST error: {e}"),
            Self::BlockStore(message) => write!(f, "{message}"),
            Self::BlockStoreCause(cause) => write!(f, "{cause}"),
            Self::Cid(message) => write!(f, "{message}"),
            Self::CoreCid(cause) => write!(f, "{cause}"),
            Self::InvalidArgument(message) => write!(f, "{message}"),
            Self::ParityRecoveryFailed(message) => write!(f, "parity recovery failed: {message}"),
            Self::Poisoned(message) => write!(f, "{message}"),
            Self::ReedSolomon(message) => write!(f, "{message}"),
            Self::Unsupported(message) => write!(f, "{message}"),
            Self::Snapshot(condition) => write!(f, "datum snapshot: {condition:?}"),
            Self::CidBridge(cause) => write!(f, "datum source CID: {cause}"),
            Self::CommitEncode(cause) => write!(f, "datum source commit: {cause}"),
            Self::MissingBlock(cid) => write!(f, "missing datum record {}", cid.as_str()),
            Self::Schema {
                operation,
                identity,
                path,
                cid,
                cause,
            } => write!(
                f,
                "{operation} {identity:?} {path} {}: {cause}",
                cid.as_str()
            ),
        }
    }
}

impl std::error::Error for DatumError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CoreCid(cause) => Some(cause),
            Self::Mst(cause) => Some(cause),
            Self::BlockStoreCause(cause) => Some(cause.as_ref()),
            Self::CidBridge(cause) => Some(cause),
            Self::CommitEncode(cause) => Some(cause.as_ref()),
            Self::Schema { cause, .. } => Some(cause.as_ref()),
            _ => None,
        }
    }
}

impl From<MstError> for DatumError {
    fn from(e: MstError) -> Self {
        Self::Mst(e)
    }
}

impl From<neco_atproto_repo::blockstore::BlockStoreError> for DatumError {
    fn from(error: neco_atproto_repo::blockstore::BlockStoreError) -> Self {
        Self::BlockStoreCause(Box::new(error))
    }
}

impl From<CidError> for DatumError {
    fn from(error: CidError) -> Self {
        Self::Cid(error.to_string())
    }
}

impl From<RsError> for DatumError {
    fn from(error: RsError) -> Self {
        Self::ReedSolomon(match error {
            RsError::InvalidParameters => "invalid Reed-Solomon parameters".to_owned(),
            RsError::TooManyErrors => "too many Reed-Solomon errors to correct".to_owned(),
            RsError::DataTooLong => {
                "Reed-Solomon data length exceeds the configured limit".to_owned()
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::DatumError;

    #[test]
    fn core_cid_failure_preserves_input_condition_and_source() {
        let cause = neco_atproto_core::Cid::new("invalid-cid").unwrap_err();
        let failure = DatumError::CoreCid(cause.clone());
        match &failure {
            DatumError::CoreCid(retained) => {
                assert_eq!(retained, &cause);
                assert_eq!(retained.input(), "invalid-cid");
                assert_eq!(retained.operation(), "Cid::new");
                assert!(matches!(
                    retained.condition(),
                    neco_atproto_core::CidCondition::MissingMultibasePrefix
                ));
            }
            _ => panic!("core CID cause must remain typed"),
        }
        assert!(std::error::Error::source(&failure)
            .unwrap()
            .downcast_ref::<neco_atproto_core::CidError>()
            .is_some());
    }

    #[test]
    fn block_store_failure_keeps_operation_cid_typed_cause_and_source() {
        use neco_atproto_repo::blockstore::{BlockStore, BlockStoreError, MemoryBlockStore};
        let cid = neco_atproto_core::Cid::new(
            neco_cid::Cid::compute(neco_cid::Codec::Raw, b"expected")
                .expect("CID")
                .to_multibase(neco_cid::Base::Base32Lower),
        )
        .unwrap();
        let cause = MemoryBlockStore::new()
            .write_block(cid.clone(), b"substitution".to_vec())
            .unwrap_err();
        assert!(
            matches!(&cause, BlockStoreError::Content { operation: "memory write", cid: target, .. } if target == &cid)
        );
        let failure = DatumError::from(cause.clone());
        assert_eq!(
            std::error::Error::source(&failure)
                .unwrap()
                .downcast_ref::<BlockStoreError>(),
            Some(&cause)
        );
    }
}
