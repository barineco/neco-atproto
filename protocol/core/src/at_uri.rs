use crate::{AtIdentifier, AtIdentifierError, Nsid, NsidError, RecordKey, RecordKeyError};

/// A validated AT URI with parsed authority and path segments.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AtUri {
    raw: String,
    authority: AtIdentifier,
    collection: Option<Nsid>,
    record_key: Option<RecordKey>,
}

impl AtUri {
    /// Creates an AT URI after validating its authority and optional collection path.
    pub fn new(value: impl Into<String>) -> Result<Self, AtUriError> {
        let value = value.into();
        let input = value.clone();
        (|| {
            let Some(rest) = value.strip_prefix("at://") else {
                return Err(AtUriCondition::MissingPrefix);
            };
            if rest.is_empty() {
                return Err(AtUriCondition::MissingAuthority);
            }
            if rest.contains('#') {
                return Err(AtUriCondition::FragmentNotAllowed);
            }

            let mut segments = rest.split('/');
            let Some(authority_source) = segments.next() else {
                return Err(AtUriCondition::MissingAuthority);
            };
            if authority_source.is_empty() {
                return Err(AtUriCondition::MissingAuthority);
            }

            let authority =
                AtIdentifier::new(authority_source).map_err(AtUriCondition::InvalidAuthority)?;
            let tail: Vec<&str> = segments.collect();

            let (collection, record_key) = match tail.as_slice() {
                [] => (None, None),
                [""] => return Err(AtUriCondition::MissingCollection),
                [collection] => {
                    let collection =
                        Nsid::new(*collection).map_err(AtUriCondition::InvalidCollection)?;
                    (Some(collection), None)
                }
                ["", _] => return Err(AtUriCondition::MissingCollection),
                [_, ""] => return Err(AtUriCondition::MissingRecordKey),
                [collection, record_key] => {
                    let collection =
                        Nsid::new(*collection).map_err(AtUriCondition::InvalidCollection)?;
                    let record_key =
                        RecordKey::new(*record_key).map_err(AtUriCondition::InvalidRecordKey)?;
                    (Some(collection), Some(record_key))
                }
                _ => return Err(AtUriCondition::TooManySegments),
            };

            let path = match (collection, record_key) {
                (Some(collection), record_key) => Some((collection, record_key)),
                (None, None) => None,
                (None, Some(_)) => return Err(AtUriCondition::MissingCollection),
            };
            Ok(Self::from_parts(authority, path))
        })()
        .map_err(|condition| AtUriError { input, condition })
    }

    pub fn from_parts(authority: AtIdentifier, path: Option<(Nsid, Option<RecordKey>)>) -> Self {
        let mut raw = format!("at://{}", authority.as_str());
        let (collection, record_key) = match path {
            Some((collection, record_key)) => {
                raw.push('/');
                raw.push_str(collection.as_str());
                if let Some(record_key) = &record_key {
                    raw.push('/');
                    raw.push_str(record_key.as_str());
                }
                (Some(collection), record_key)
            }
            None => (None, None),
        };
        Self {
            raw,
            authority,
            collection,
            record_key,
        }
    }

    /// 構文解析前の AT URI 文字列を返す。
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn authority(&self) -> &AtIdentifier {
        &self.authority
    }

    pub fn collection(&self) -> Option<&Nsid> {
        self.collection.as_ref()
    }

    pub fn record_key(&self) -> Option<&RecordKey> {
        self.record_key.as_ref()
    }
}

/// Errors returned while constructing [`AtUri`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtUriCondition {
    MissingPrefix,
    MissingAuthority,
    FragmentNotAllowed,
    MissingCollection,
    MissingRecordKey,
    TooManySegments,
    InvalidAuthority(AtIdentifierError),
    InvalidCollection(NsidError),
    InvalidRecordKey(RecordKeyError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtUriError {
    input: String,
    condition: AtUriCondition,
}

impl AtUriError {
    pub fn input(&self) -> &str {
        &self.input
    }
    pub fn condition(&self) -> &AtUriCondition {
        &self.condition
    }
    pub fn operation(&self) -> &'static str {
        "AtUri::new"
    }
    pub fn origin(&self) -> &'static str {
        "supplied input"
    }
}

impl std::fmt::Display for AtUriError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AtUri: {:?}", self.condition)
    }
}

impl std::error::Error for AtUriError {}
