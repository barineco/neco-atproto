/// A validated wrapper for ATProto handles.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Handle(String);

impl Handle {
    /// Creates a handle after validating its DNS-like labels.
    pub fn new(value: impl Into<String>) -> Result<Self, HandleError> {
        let value = value.into();
        let input = value.clone();
        (|| {
            if value.len() > 253 {
                return Err(HandleCondition::TooLong);
            }

            let Some((prefix, tld)) = value.rsplit_once('.') else {
                return Err(HandleCondition::NotEnoughSegments);
            };

            for label in prefix.split('.').chain(std::iter::once(tld)) {
                if !is_valid_domain_label(label) {
                    return Err(HandleCondition::InvalidLabel);
                }
            }

            if !tld.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
                return Err(HandleCondition::InvalidTld);
            }

            Ok(Self(value.to_ascii_lowercase()))
        })()
        .map_err(|condition| HandleError { input, condition })
    }

    /// 正規化済みの小文字ハンドルを返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Errors returned while constructing [`Handle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandleCondition {
    TooLong,
    NotEnoughSegments,
    InvalidLabel,
    InvalidTld,
}

pub(crate) fn is_valid_domain_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }

    let mut chars = label.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let Some(last) = label.chars().last() else {
        return false;
    };
    if !first.is_ascii_alphabetic() && !first.is_ascii_digit() {
        return false;
    }
    if !last.is_ascii_alphabetic() && !last.is_ascii_digit() {
        return false;
    }

    label
        .chars()
        .all(|ch| ch.is_ascii_alphabetic() || ch.is_ascii_digit() || ch == '-')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleError {
    input: String,
    condition: HandleCondition,
}

impl HandleError {
    pub fn input(&self) -> &str {
        &self.input
    }
    pub fn condition(&self) -> &HandleCondition {
        &self.condition
    }
    pub fn operation(&self) -> &'static str {
        "Handle::new"
    }
    pub fn origin(&self) -> &'static str {
        "supplied input"
    }
}

impl std::fmt::Display for HandleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Handle: {:?}", self.condition)
    }
}

impl std::error::Error for HandleError {}
