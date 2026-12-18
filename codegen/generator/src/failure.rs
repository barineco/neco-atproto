use crate::preset::PresetFailure;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    Arguments,
    Read,
    Json,
    Schema,
    PathEscape,
    MissingIdentity,
    DuplicateIdentity,
    SelectionMismatch,
    ManifestDigestMismatch,
    BytesMismatch,
    Sha256Mismatch,
    GitBlobMismatch,
    DocumentIdentity,
    ReferenceTarget,
    ProfileDecode,
    Lowering,
    LoweringCertificate,
    Exchange,
    Write,
    Render,
    MissingField,
}

#[derive(Debug, Serialize)]
pub struct Failure {
    pub identity: String,
    pub condition: Condition,
    pub expected: Value,
    pub observed: Value,
    #[serde(skip)]
    pub preset_failure: Option<Box<PresetFailure>>,
    #[serde(skip)]
    pub source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Failure {
    pub fn new(
        identity: impl Into<String>,
        condition: Condition,
        expected: impl Into<Value>,
        observed: impl Into<Value>,
    ) -> Self {
        Self {
            identity: identity.into(),
            condition,
            expected: expected.into(),
            observed: observed.into(),
            preset_failure: None,
            source: None,
        }
    }
    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }
    pub fn preset(cause: PresetFailure) -> Self {
        let mut failure = Self::new(
            "standard preset",
            Condition::ProfileDecode,
            "trusted bytes, profile reference and sources",
            format!("{cause:?}"),
        );
        failure.preset_failure = Some(Box::new(cause));
        failure
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{:?} ({}): expected {}, observed {}",
            self.condition, self.identity, self.expected, self.observed
        )
    }
}

impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn std::error::Error + 'static))
    }
}

pub type Result<T> = std::result::Result<T, Failure>;
