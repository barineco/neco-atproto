//! Commit block codec.

use crate::cid_bridge::{cid_to_cbor_tag, decode_cid_tag, decode_optional_cid_tag, CidBridgeError};
use neco_atproto_core::{Cid, Did, DidError, Tid, TidError};
use neco_atproto_identity::EcdsaSignature;
use neco_cbor::{decode_dag, encode_dag, AccessError, CborValue, DecodeError, EncodeError};

use core::fmt;

pub const COMMIT_VERSION: u64 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedCommitData {
    version: u64,
    did: Did,
    rev: Tid,
    data: Cid,
    prev: Option<Cid>,
}

impl UnsignedCommitData {
    pub fn new(
        did: String,
        rev: String,
        data: Cid,
        prev: Option<Cid>,
    ) -> Result<Self, CommitInitError> {
        let did = Did::new(did).map_err(CommitInitError::InvalidDid)?;
        let rev = Tid::new(rev).map_err(CommitInitError::InvalidRev)?;
        crate::cid_bridge::repository_cid(&data).map_err(CommitInitError::InvalidCid)?;
        if let Some(cid) = prev.as_ref() {
            crate::cid_bridge::repository_cid(cid).map_err(CommitInitError::InvalidCid)?;
        }

        Ok(Self {
            version: COMMIT_VERSION,
            did,
            rev,
            data,
            prev,
        })
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn did(&self) -> &Did {
        &self.did
    }

    pub fn rev(&self) -> &Tid {
        &self.rev
    }

    pub fn data(&self) -> &Cid {
        &self.data
    }

    pub fn prev(&self) -> Option<&Cid> {
        self.prev.as_ref()
    }

    /// ```compile_fail,E0308
    /// fn reject_63(u: &neco_atproto_repo::UnsignedCommitData) { let _ = u.with_sig([1u8; 63]); }
    /// ```
    pub fn with_sig(&self, sig: EcdsaSignature) -> CommitData {
        CommitData {
            version: self.version,
            did: self.did.clone(),
            rev: self.rev.clone(),
            data: self.data.clone(),
            prev: self.prev.clone(),
            sig,
        }
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, CommitEncodeError> {
        encode_unsigned_commit_data(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitData {
    version: u64,
    did: Did,
    rev: Tid,
    data: Cid,
    prev: Option<Cid>,
    sig: EcdsaSignature,
}

impl CommitData {
    pub fn decode(bytes: &[u8]) -> Result<Self, CommitDecodeError> {
        let value = decode_dag(bytes).map_err(CommitDecodeError::DagCbor)?;
        let version = value
            .required_unsigned("version")
            .map_err(CommitDecodeError::from_access)?;
        if version != COMMIT_VERSION {
            return Err(CommitDecodeError::UnsupportedVersion(version));
        }

        let did = Did::new(
            value
                .required_text("did")
                .map_err(CommitDecodeError::from_access)?,
        )
        .map_err(CommitDecodeError::InvalidDid)?;
        let rev = Tid::new(
            value
                .required_text("rev")
                .map_err(CommitDecodeError::from_access)?,
        )
        .map_err(CommitDecodeError::InvalidRev)?;
        let data = decode_cid_tag(
            value
                .get("data")
                .ok_or_else(|| CommitDecodeError::MissingField("data".into()))?,
        )
        .map_err(CommitDecodeError::InvalidCid)?;
        let prev = decode_optional_cid_tag(
            value
                .get("prev")
                .ok_or_else(|| CommitDecodeError::MissingField("prev".into()))?,
        )
        .map_err(CommitDecodeError::InvalidCid)?;
        let raw_sig = value
            .required_bytes("sig")
            .map_err(CommitDecodeError::from_access)?;
        let sig = EcdsaSignature::from_bytes(raw_sig)
            .map_err(|err| CommitDecodeError::SignatureLength(err.actual()))?;
        crate::cid_bridge::repository_cid(&data).map_err(CommitDecodeError::InvalidCid)?;
        if let Some(cid) = prev.as_ref() {
            crate::cid_bridge::repository_cid(cid).map_err(CommitDecodeError::InvalidCid)?;
        }

        let commit = Self {
            version,
            did,
            rev,
            data,
            prev,
            sig,
        };
        if commit.signed_bytes().map_err(CommitDecodeError::Encode)? != bytes {
            return Err(CommitDecodeError::NonCanonicalShape);
        }
        Ok(commit)
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    pub fn did(&self) -> &Did {
        &self.did
    }

    pub fn rev(&self) -> &Tid {
        &self.rev
    }

    pub fn data(&self) -> &Cid {
        &self.data
    }

    pub fn prev(&self) -> Option<&Cid> {
        self.prev.as_ref()
    }

    pub fn sig(&self) -> &EcdsaSignature {
        &self.sig
    }

    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, CommitEncodeError> {
        encode_unsigned_commit(self)
    }

    pub fn signed_bytes(&self) -> Result<Vec<u8>, CommitEncodeError> {
        encode_signed_commit(self)
    }
}

pub(crate) fn encode_unsigned_commit_data(
    commit: &UnsignedCommitData,
) -> Result<Vec<u8>, CommitEncodeError> {
    let unsigned = unsigned_commit_value(
        commit.version(),
        commit.did(),
        commit.rev(),
        commit.data(),
        commit.prev(),
    )?;
    encode_dag(&unsigned).map_err(CommitEncodeError::DagCbor)
}

pub(crate) fn encode_unsigned_commit(commit: &CommitData) -> Result<Vec<u8>, CommitEncodeError> {
    let unsigned = unsigned_commit_value(
        commit.version(),
        commit.did(),
        commit.rev(),
        commit.data(),
        commit.prev(),
    )?;
    encode_dag(&unsigned).map_err(CommitEncodeError::DagCbor)
}

pub(crate) fn encode_signed_commit(commit: &CommitData) -> Result<Vec<u8>, CommitEncodeError> {
    let mut entries = match unsigned_commit_value(
        commit.version(),
        commit.did(),
        commit.rev(),
        commit.data(),
        commit.prev(),
    )? {
        CborValue::Map(entries) => entries,
        _ => return Err(CommitEncodeError::InvalidCommitShape),
    };
    entries.push((
        CborValue::Text("sig".into()),
        CborValue::Bytes(commit.sig().as_bytes().to_vec()),
    ));
    encode_dag(&CborValue::Map(entries)).map_err(CommitEncodeError::DagCbor)
}

fn unsigned_commit_value(
    version: u64,
    did: &Did,
    rev: &Tid,
    data: &Cid,
    prev: Option<&Cid>,
) -> Result<CborValue, CommitEncodeError> {
    Ok(CborValue::Map(vec![
        (
            CborValue::Text("data".into()),
            cid_to_cbor_tag(data).map_err(CommitEncodeError::CidBridge)?,
        ),
        (
            CborValue::Text("did".into()),
            CborValue::Text(did.as_str().to_owned()),
        ),
        (
            CborValue::Text("prev".into()),
            match prev {
                Some(prev) => cid_to_cbor_tag(prev).map_err(CommitEncodeError::CidBridge)?,
                None => CborValue::Null,
            },
        ),
        (
            CborValue::Text("rev".into()),
            CborValue::Text(rev.as_str().to_owned()),
        ),
        (
            CborValue::Text("version".into()),
            CborValue::Unsigned(version),
        ),
    ]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitInitError {
    InvalidDid(DidError),
    InvalidRev(TidError),
    InvalidCid(CidBridgeError),
}

impl fmt::Display for CommitInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDid(error) => write!(f, "invalid DID: {error:?}"),
            Self::InvalidRev(error) => write!(f, "invalid TID: {error:?}"),
            Self::InvalidCid(error) => write!(f, "invalid repository CID: {error}"),
        }
    }
}

impl std::error::Error for CommitInitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidDid(cause) => Some(cause),
            Self::InvalidRev(cause) => Some(cause),
            Self::InvalidCid(cause) => Some(cause),
        }
    }
}

#[derive(Debug, Clone)]
pub enum CommitDecodeError {
    DagCbor(DecodeError),
    MissingField(String),
    TypeMismatch {
        field: String,
        expected: &'static str,
    },
    UnsupportedVersion(u64),
    InvalidDid(DidError),
    InvalidRev(TidError),
    InvalidCid(CidBridgeError),
    SignatureLength(usize),
    NonCanonicalShape,
    Encode(CommitEncodeError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitEncodeError {
    CidBridge(CidBridgeError),
    DagCbor(EncodeError),
    InvalidCommitShape,
}

impl CommitDecodeError {
    fn from_access(error: AccessError) -> Self {
        match error {
            AccessError::NotAMap => Self::TypeMismatch {
                field: "<root>".into(),
                expected: "map",
            },
            AccessError::MissingField(field) => Self::MissingField(field),
            AccessError::TypeMismatch { field, expected } => Self::TypeMismatch { field, expected },
        }
    }
}

impl fmt::Display for CommitDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DagCbor(e) => write!(f, "DAG-CBOR decode: {e}"),
            Self::MissingField(field) => write!(f, "missing field: {field}"),
            Self::TypeMismatch { field, expected } => {
                write!(f, "field \"{field}\": expected {expected}")
            }
            Self::UnsupportedVersion(v) => write!(f, "unsupported commit version: {v}"),
            Self::InvalidDid(e) => write!(f, "invalid DID: {e:?}"),
            Self::InvalidRev(e) => write!(f, "invalid TID: {e:?}"),
            Self::InvalidCid(e) => write!(f, "invalid CID: {e}"),
            Self::SignatureLength(length) => {
                write!(f, "commit signature requires raw64, got {length} bytes")
            }
            Self::NonCanonicalShape => f.write_str("signed commit bytes have a noncanonical shape"),
            Self::Encode(cause) => write!(f, "commit deterministic re-encoding: {cause}"),
        }
    }
}

impl std::error::Error for CommitDecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::DagCbor(cause) => Some(cause),
            Self::InvalidDid(cause) => Some(cause),
            Self::InvalidRev(cause) => Some(cause),
            Self::InvalidCid(cause) => Some(cause),
            Self::Encode(cause) => Some(cause),
            _ => None,
        }
    }
}

impl fmt::Display for CommitEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CidBridge(error) => write!(f, "CID bridge error: {error}"),
            Self::DagCbor(error) => write!(f, "DAG-CBOR encode: {error}"),
            Self::InvalidCommitShape => f.write_str("invalid commit shape"),
        }
    }
}

impl std::error::Error for CommitEncodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::CidBridge(cause) => Some(cause),
            Self::DagCbor(cause) => Some(cause),
            _ => None,
        }
    }
}

impl PartialEq for CommitDecodeError {
    fn eq(&self, other: &Self) -> bool {
        core::mem::discriminant(self) == core::mem::discriminant(other)
    }
}

impl Eq for CommitDecodeError {}
