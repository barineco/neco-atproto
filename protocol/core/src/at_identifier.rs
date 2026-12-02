use crate::{Did, DidError, Handle, HandleError};

/// A validated AT identifier, either a DID or a handle.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AtIdentifier {
    Did(Did),
    Handle(Handle),
}

impl AtIdentifier {
    /// Creates an AT identifier by choosing the matching validated primitive.
    pub fn new(value: impl Into<String>) -> Result<Self, AtIdentifierError> {
        let value = value.into();
        if value.starts_with("did:") {
            Did::new(value)
                .map(Self::Did)
                .map_err(AtIdentifierError::Did)
        } else {
            Handle::new(value)
                .map(Self::Handle)
                .map_err(AtIdentifierError::Handle)
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Did(did) => did.as_str(),
            Self::Handle(handle) => handle.as_str(),
        }
    }
}

/// Errors returned while constructing [`AtIdentifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtIdentifierError {
    Did(DidError),
    Handle(HandleError),
}

impl AtIdentifierError {
    pub fn operation(&self) -> &'static str {
        "AtIdentifier::new"
    }
    pub fn origin(&self) -> &'static str {
        "supplied input"
    }
    pub fn input(&self) -> &str {
        match self {
            Self::Did(error) => error.input(),
            Self::Handle(error) => error.input(),
        }
    }
}
impl std::fmt::Display for AtIdentifierError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Did(error) => std::fmt::Display::fmt(error, f),
            Self::Handle(error) => std::fmt::Display::fmt(error, f),
        }
    }
}
impl std::error::Error for AtIdentifierError {}
