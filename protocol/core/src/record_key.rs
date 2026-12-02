/// A validated wrapper for record keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RecordKey(String);

impl RecordKey {
    /// Creates a record key after validating its path-segment-safe characters.
    pub fn new(value: impl Into<String>) -> Result<Self, RecordKeyError> {
        let value = value.into();
        let input = value.clone();
        (|| {
            if value.is_empty() {
                return Err(RecordKeyCondition::Empty);
            }
            if value.len() > 512 {
                return Err(RecordKeyCondition::TooLong);
            }
            if value == "." || value == ".." {
                return Err(RecordKeyCondition::ReservedValue);
            }
            if !value.chars().all(is_valid_record_key_char) {
                return Err(RecordKeyCondition::InvalidCharacter);
            }
            Ok(Self(value))
        })()
        .map_err(|condition| RecordKeyError { input, condition })
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Errors returned while constructing [`RecordKey`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordKeyCondition {
    Empty,
    TooLong,
    ReservedValue,
    InvalidCharacter,
}

fn is_valid_record_key_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ':' | '~')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordKeyError {
    input: String,
    condition: RecordKeyCondition,
}

impl RecordKeyError {
    pub fn input(&self) -> &str {
        &self.input
    }
    pub fn condition(&self) -> &RecordKeyCondition {
        &self.condition
    }
    pub fn operation(&self) -> &'static str {
        "RecordKey::new"
    }
    pub fn origin(&self) -> &'static str {
        "supplied input"
    }
}

impl std::fmt::Display for RecordKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RecordKey: {:?}", self.condition)
    }
}

impl std::error::Error for RecordKeyError {}
