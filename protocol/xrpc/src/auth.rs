//! App-password value validation.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPassword(String);

impl AppPassword {
    pub fn new(value: impl Into<String>) -> Result<Self, AppPasswordError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(AppPasswordError::Empty);
        }
        Ok(Self(value))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppPasswordError {
    Empty,
}
