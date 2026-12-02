//! Error types for repo primitives.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordLocatorError {
    MissingCollection,
    MissingRecordKey,
    UnresolvedAuthority(neco_atproto_core::DidError),
}
