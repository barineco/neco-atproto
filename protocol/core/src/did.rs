/// A validated wrapper for DIDs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Did(String);

impl Did {
    /// Creates a DID after validating its method and identifier.
    pub fn new(value: impl Into<String>) -> Result<Self, DidError> {
        let value = value.into();
        let input = value.clone();
        (|| {
            if value.len() > 2048 {
                return Err(DidCondition::TooLong);
            }
            if !value.starts_with("did:") {
                return Err(DidCondition::MissingPrefix);
            }

            let rest = &value[4..];
            if rest.is_empty() {
                return Err(DidCondition::MissingMethod);
            }

            let (method, identifier) = rest
                .split_once(':')
                .ok_or(DidCondition::MissingIdentifier)?;
            if method.is_empty() {
                return Err(DidCondition::MissingMethod);
            }
            if !method.chars().all(|ch| ch.is_ascii_lowercase()) {
                return Err(DidCondition::InvalidMethod);
            }
            if identifier.is_empty() {
                return Err(DidCondition::MissingIdentifier);
            }
            if !is_valid_did_identifier(identifier) {
                return Err(DidCondition::InvalidIdentifier);
            }

            Ok(Self(value))
        })()
        .map_err(|condition| DidError { input, condition })
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Errors returned while constructing [`Did`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DidCondition {
    TooLong,
    MissingPrefix,
    MissingMethod,
    InvalidMethod,
    MissingIdentifier,
    InvalidIdentifier,
}

fn is_valid_did_identifier(identifier: &str) -> bool {
    let bytes = identifier.as_bytes();
    bytes
        .last()
        .is_some_and(|last| !matches!(last, b':' | b'%'))
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'%'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidError {
    input: String,
    condition: DidCondition,
}

impl DidError {
    pub fn input(&self) -> &str {
        &self.input
    }
    pub fn condition(&self) -> &DidCondition {
        &self.condition
    }
    pub fn operation(&self) -> &'static str {
        "Did::new"
    }
    pub fn origin(&self) -> &'static str {
        "supplied input"
    }
}

impl std::fmt::Display for DidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Did: {:?}", self.condition)
    }
}

impl std::error::Error for DidError {}
