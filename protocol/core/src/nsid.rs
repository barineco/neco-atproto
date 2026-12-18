use crate::handle::is_valid_domain_label;

/// A validated wrapper for NSIDs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Nsid(String);

impl Nsid {
    /// Creates an NSID after validating its authority-like labels and final name.
    pub fn new(value: impl Into<String>) -> Result<Self, NsidError> {
        let value = value.into();
        let input = value.clone();
        (|| {
            if value.len() > 317 {
                return Err(NsidCondition::TooLong);
            }

            let Some((authority, name)) = value.rsplit_once('.') else {
                return Err(NsidCondition::NotEnoughSegments);
            };
            let Some((first_label, _)) = authority.split_once('.') else {
                return Err(NsidCondition::NotEnoughSegments);
            };
            if authority.len() > 253 {
                return Err(NsidCondition::AuthorityTooLong);
            }

            for label in authority.split('.') {
                if !is_valid_domain_label(label) {
                    return Err(NsidCondition::InvalidAuthorityLabel);
                }
            }

            if !first_label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
            {
                return Err(NsidCondition::AuthorityStartsWithDigit);
            }

            if !is_valid_nsid_name(name) {
                return Err(NsidCondition::InvalidName);
            }

            Ok(Self(format!("{}.{}", authority.to_ascii_lowercase(), name)))
        })()
        .map_err(|condition| NsidError { input, condition })
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Errors returned while constructing [`Nsid`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NsidCondition {
    TooLong,
    AuthorityTooLong,
    NotEnoughSegments,
    InvalidAuthorityLabel,
    AuthorityStartsWithDigit,
    InvalidName,
}

fn is_valid_nsid_name(name: &str) -> bool {
    if name.len() > 63 {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsidError {
    input: String,
    condition: NsidCondition,
}

impl NsidError {
    pub fn input(&self) -> &str {
        &self.input
    }
    pub fn condition(&self) -> &NsidCondition {
        &self.condition
    }
    pub fn operation(&self) -> &'static str {
        "Nsid::new"
    }
    pub fn origin(&self) -> &'static str {
        "supplied input"
    }
}

impl std::fmt::Display for NsidError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Nsid: {:?}", self.condition)
    }
}

impl std::error::Error for NsidError {}
