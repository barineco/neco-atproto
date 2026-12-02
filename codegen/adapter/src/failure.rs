use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    Json,
    Source,
    Document,
    Translation,
    Profile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Condition {
    JsonSyntax,
    DuplicateKey,
    NumberDomain,
    DepthLimit,
    DigestMismatch,
    SourceIdentity,
    DuplicateSource,
    LexiconVersion,
    InvalidIdentity,
    EmptyDefinitions,
    MainPlacement,
    UnknownType,
    TypeContext,
    MissingAttribute,
    MissingRequiredAttribute,
    AttributeType,
    ExclusiveAttributes,
    InvalidConstraintRange,
    InvalidDefault,
    PresenceName,
    DuplicateName,
    UnresolvedReference,
    InvalidReferenceTarget,
    EmptyClosedUnion,
    InvalidRecordKey,
    InvalidPermission,
    ProfileDecode,
    InvalidPolicy,
    DuplicatePolicy,
    PolicyLibraryMismatch,
    PolicySourceMismatch,
    PolicyTargetMismatch,
    UnusedPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterFailure {
    pub phase: Phase,
    pub path: String,
    pub condition: Condition,
    pub detail: String,
}

impl AdapterFailure {
    pub fn new(
        phase: Phase,
        path: impl Into<String>,
        condition: Condition,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            phase,
            path: path.into(),
            condition,
            detail: detail.into(),
        }
    }
}
impl std::fmt::Display for AdapterFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:?} {:?} at {}: {}",
            self.phase, self.condition, self.path, self.detail
        )
    }
}
impl std::error::Error for AdapterFailure {}
pub type Result<T> = std::result::Result<T, AdapterFailure>;
