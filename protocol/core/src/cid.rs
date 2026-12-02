/// A validated wrapper for lowercase base32 CIDv1 strings.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Cid(String);

impl Cid {
    /// Creates a CID after decoding its lowercase base32 multibase representation.
    pub fn new(value: impl Into<String>) -> Result<Self, CidError> {
        let value = value.into();
        let input = value.clone();
        (|| {
            if !value.starts_with('b') {
                return Err(CidCondition::MissingMultibasePrefix);
            }
            if value.len() < 2
                || !value
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
            {
                return Err(CidCondition::InvalidCharacter);
            }
            neco_cid::Cid::from_multibase(&value)
                .map_err(|cause| CidCondition::InvalidCid(cause.to_string()))?;
            Ok(Self(value))
        })()
        .map_err(|condition| CidError { input, condition })
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Errors returned while constructing [`Cid`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CidCondition {
    MissingMultibasePrefix,
    InvalidCharacter,
    InvalidCid(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidError {
    input: String,
    condition: CidCondition,
}

impl CidError {
    pub fn input(&self) -> &str {
        &self.input
    }
    pub fn condition(&self) -> &CidCondition {
        &self.condition
    }
    pub fn operation(&self) -> &'static str {
        "Cid::new"
    }
    pub fn origin(&self) -> &'static str {
        "supplied input"
    }
}

impl std::fmt::Display for CidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Cid: {:?}", self.condition)
    }
}

impl std::error::Error for CidError {}
