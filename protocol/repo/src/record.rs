//! Read-only record location primitives for ATProto repos.

use crate::error::RecordLocatorError;
use neco_atproto_core::{AtUri, Did, Nsid, RecordKey};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordLocator {
    repo: Did,
    collection: Nsid,
    record_key: RecordKey,
}

impl RecordLocator {
    pub fn new(repo: Did, collection: Nsid, record_key: RecordKey) -> Self {
        Self {
            repo,
            collection,
            record_key,
        }
    }

    pub fn from_at_uri(uri: &AtUri) -> Result<Self, RecordLocatorError> {
        let collection = uri
            .collection()
            .cloned()
            .ok_or(RecordLocatorError::MissingCollection)?;
        let record_key = uri
            .record_key()
            .cloned()
            .ok_or(RecordLocatorError::MissingRecordKey)?;

        let repo =
            Did::new(uri.authority().as_str()).map_err(RecordLocatorError::UnresolvedAuthority)?;
        Ok(Self::new(repo, collection, record_key))
    }

    pub fn repo(&self) -> &Did {
        &self.repo
    }

    pub fn collection(&self) -> &Nsid {
        &self.collection
    }

    pub fn record_key(&self) -> &RecordKey {
        &self.record_key
    }

    pub fn at_uri(&self) -> AtUri {
        AtUri::new(format!(
            "at://{}/{}/{}",
            self.repo.as_str(),
            self.collection.as_str(),
            self.record_key.as_str()
        ))
        .expect("record locator always renders a valid AT URI")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RepositoryPath(String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepositoryPathError {
    pub input: String,
    pub condition: RepositoryPathCondition,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepositoryPathCondition {
    SegmentCount,
    Collection(neco_atproto_core::NsidError),
    RecordKey(neco_atproto_core::RecordKeyError),
}

impl RepositoryPath {
    pub fn new(collection: &Nsid, key: &RecordKey) -> Self {
        Self(format!("{}/{}", collection.as_str(), key.as_str()))
    }

    pub fn parse(input: &str) -> Result<Self, RepositoryPathError> {
        let fail = |condition| RepositoryPathError {
            input: input.to_owned(),
            condition,
        };
        let (collection, key) = input
            .split_once('/')
            .ok_or_else(|| fail(RepositoryPathCondition::SegmentCount))?;
        if key.contains('/') {
            return Err(fail(RepositoryPathCondition::SegmentCount));
        }
        let collection = Nsid::new(collection)
            .map_err(|cause| fail(RepositoryPathCondition::Collection(cause)))?;
        let key =
            RecordKey::new(key).map_err(|cause| fail(RepositoryPathCondition::RecordKey(cause)))?;
        Ok(Self::new(&collection, &key))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl RecordLocator {
    pub fn path(&self) -> RepositoryPath {
        RepositoryPath::new(self.collection(), self.record_key())
    }
}

impl std::fmt::Display for RepositoryPathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RepositoryPath::parse {:?}: {:?}",
            self.input, self.condition
        )
    }
}

impl std::error::Error for RepositoryPathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.condition {
            RepositoryPathCondition::Collection(cause) => Some(cause),
            RepositoryPathCondition::RecordKey(cause) => Some(cause),
            RepositoryPathCondition::SegmentCount => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordAdmissionError {
    pub cid: neco_atproto_core::Cid,
    pub condition: RecordAdmissionCondition,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordAdmissionCondition {
    Cid(crate::cid_bridge::CidBridgeError),
    Codec(neco_cid::Codec),
    Decode(neco_cbor::DecodeError),
    Encode(neco_cbor::EncodeError),
    Size { actual: usize, maximum: usize },
    NonCanonical,
    ObjectRequired,
    TypeRequired,
    SignedIntegerRange(u64),
}

pub fn admit_record(
    cid: &neco_atproto_core::Cid,
    bytes: &[u8],
) -> Result<(), RecordAdmissionError> {
    let fail = |condition| RecordAdmissionError {
        cid: cid.clone(),
        condition,
    };
    if bytes.len() > 1024 * 1024 {
        return Err(fail(RecordAdmissionCondition::Size {
            actual: bytes.len(),
            maximum: 1024 * 1024,
        }));
    }
    let binary = crate::cid_bridge::core_cid_to_binary(cid)
        .map_err(|cause| fail(RecordAdmissionCondition::Cid(cause)))?;
    if binary.codec() != neco_cid::Codec::DagCbor {
        return Err(fail(RecordAdmissionCondition::Codec(binary.codec())));
    }
    crate::cid_bridge::verify_block(cid, bytes)
        .map_err(|cause| fail(RecordAdmissionCondition::Cid(cause)))?;
    let value = neco_cbor::decode_dag(bytes)
        .map_err(|cause| fail(RecordAdmissionCondition::Decode(cause)))?;
    if neco_cbor::encode_dag(&value)
        .map_err(|cause| fail(RecordAdmissionCondition::Encode(cause)))?
        != bytes
    {
        return Err(fail(RecordAdmissionCondition::NonCanonical));
    }
    if !matches!(value, neco_cbor::CborValue::Map(_)) {
        return Err(fail(RecordAdmissionCondition::ObjectRequired));
    }
    if value
        .get("$type")
        .and_then(neco_cbor::CborValue::as_text)
        .is_none_or(str::is_empty)
    {
        return Err(fail(RecordAdmissionCondition::TypeRequired));
    }
    fn check(value: &neco_cbor::CborValue) -> Result<(), RecordAdmissionCondition> {
        match value {
            neco_cbor::CborValue::Unsigned(value) if *value > i64::MAX as u64 => {
                Err(RecordAdmissionCondition::SignedIntegerRange(*value))
            }
            neco_cbor::CborValue::Array(items) => items.iter().try_for_each(check),
            neco_cbor::CborValue::Map(entries) => {
                entries.iter().try_for_each(|(_, value)| check(value))
            }
            neco_cbor::CborValue::Tag(_, _) => crate::cid_bridge::decode_cid_tag(value)
                .map(|_| ())
                .map_err(RecordAdmissionCondition::Cid),
            _ => Ok(()),
        }
    }
    check(&value).map_err(fail)
}

impl std::fmt::Display for RecordAdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "admit record {}: {:?}",
            self.cid.as_str(),
            self.condition
        )
    }
}

impl std::error::Error for RecordAdmissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.condition {
            RecordAdmissionCondition::Cid(cause) => Some(cause),
            RecordAdmissionCondition::Decode(cause) => Some(cause),
            RecordAdmissionCondition::Encode(cause) => Some(cause),
            _ => None,
        }
    }
}
