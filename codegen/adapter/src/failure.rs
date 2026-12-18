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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterFailure {
    pub phase: Phase,
    pub path: String,
    pub condition: Condition,
    pub detail: String,
    #[serde(skip)]
    source: Option<std::sync::Arc<dyn std::error::Error + Send + Sync + 'static>>,
}

impl PartialEq for AdapterFailure {
    fn eq(&self, other: &Self) -> bool {
        self.phase == other.phase
            && self.path == other.path
            && self.condition == other.condition
            && self.detail == other.detail
    }
}

impl Eq for AdapterFailure {}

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
            source: None,
        }
    }

    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(std::sync::Arc::new(source));
        self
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
impl std::error::Error for AdapterFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn std::error::Error + 'static))
    }
}
pub type Result<T> = std::result::Result<T, AdapterFailure>;
