//! Bridges between core CID strings and binary CID structures.

use neco_atproto_core::{Cid as CoreCid, CidError as CoreCidError};
use neco_cbor::CborValue;
use neco_cid::{Base, Cid as BinaryCid, CidError, Codec};

use core::fmt;

const CID_TAG: u64 = 42;
const CID_MULTIBASE_IDENTITY_PREFIX: u8 = 0x00;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CidBridgeError {
    InvalidMultibase(CidError),
    InvalidCoreCid(CoreCidError),
    NotATag,
    WrongTag(u64),
    NotBytes,
    MissingPrefix,
    InvalidBinary(CidError),
    Compute(CidError),
    TrailingData,
    ContentMismatch { cid: CoreCid, actual: CoreCid },
    RepositoryCodec { cid: CoreCid, actual: Codec },
}

impl fmt::Display for CidBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMultibase(e) => write!(f, "invalid multibase CID: {e}"),
            Self::InvalidCoreCid(e) => write!(f, "invalid core CID: {e:?}"),
            Self::NotATag => f.write_str("expected CBOR tag"),
            Self::WrongTag(tag) => write!(f, "expected tag 42, got tag {tag}"),
            Self::NotBytes => f.write_str("tag 42 payload must be bytes"),
            Self::MissingPrefix => f.write_str("tag 42 payload missing 0x00 prefix"),
            Self::InvalidBinary(e) => write!(f, "invalid binary CID: {e}"),
            Self::Compute(e) => write!(f, "CID computation failed: {e}"),
            Self::TrailingData => f.write_str("trailing data after CID"),
            Self::ContentMismatch { cid, actual } => {
                write!(
                    f,
                    "block content mismatch for {}: observed {}",
                    cid.as_str(),
                    actual.as_str()
                )
            }
            Self::RepositoryCodec { cid, actual } => write!(
                f,
                "repository link {} requires DAG-CBOR, got {actual:?}",
                cid.as_str()
            ),
        }
    }
}

impl std::error::Error for CidBridgeError {}

pub fn core_cid_to_binary(cid: &CoreCid) -> Result<BinaryCid, CidBridgeError> {
    BinaryCid::from_multibase(cid.as_str()).map_err(CidBridgeError::InvalidMultibase)
}

pub fn binary_cid_to_core(cid: &BinaryCid) -> Result<CoreCid, CidBridgeError> {
    CoreCid::new(cid.to_multibase(Base::Base32Lower)).map_err(CidBridgeError::InvalidCoreCid)
}

pub fn compute_cid(codec: Codec, bytes: &[u8]) -> Result<BinaryCid, CidBridgeError> {
    BinaryCid::compute(codec, bytes).map_err(CidBridgeError::Compute)
}

pub fn verify_block(cid: &CoreCid, bytes: &[u8]) -> Result<(), CidBridgeError> {
    let binary = core_cid_to_binary(cid)?;
    let actual = compute_cid(binary.codec(), bytes)?;
    if actual != binary {
        return Err(CidBridgeError::ContentMismatch {
            cid: cid.clone(),
            actual: binary_cid_to_core(&actual)?,
        });
    }
    Ok(())
}

pub fn repository_cid(cid: &CoreCid) -> Result<(), CidBridgeError> {
    let binary = core_cid_to_binary(cid)?;
    if binary.codec() != Codec::DagCbor {
        return Err(CidBridgeError::RepositoryCodec {
            cid: cid.clone(),
            actual: binary.codec(),
        });
    }
    Ok(())
}

pub(crate) fn cid_to_cbor_tag(cid: &CoreCid) -> Result<CborValue, CidBridgeError> {
    let binary = core_cid_to_binary(cid)?;
    let cid_bytes = binary.to_bytes();
    let mut payload = Vec::with_capacity(cid_bytes.len() + 1);
    payload.push(CID_MULTIBASE_IDENTITY_PREFIX);
    payload.extend_from_slice(&cid_bytes);
    Ok(CborValue::Tag(CID_TAG, Box::new(CborValue::Bytes(payload))))
}

/// Decode a CBOR tag 42 CID link to a core CID string.
pub fn decode_cid_tag(value: &CborValue) -> Result<CoreCid, CidBridgeError> {
    let (tag, payload) = value.as_tag().ok_or(CidBridgeError::NotATag)?;
    if tag != CID_TAG {
        return Err(CidBridgeError::WrongTag(tag));
    }
    let bytes = payload.as_bytes().ok_or(CidBridgeError::NotBytes)?;
    let (prefix, rest) = bytes.split_first().ok_or(CidBridgeError::MissingPrefix)?;
    if *prefix != CID_MULTIBASE_IDENTITY_PREFIX {
        return Err(CidBridgeError::MissingPrefix);
    }
    let (cid, consumed) = BinaryCid::from_bytes(rest).map_err(CidBridgeError::InvalidBinary)?;
    if consumed != rest.len() {
        return Err(CidBridgeError::TrailingData);
    }
    binary_cid_to_core(&cid)
}

/// Decode an optional CID: null → None, tag 42 → Some(CoreCid).
pub fn decode_optional_cid_tag(value: &CborValue) -> Result<Option<CoreCid>, CidBridgeError> {
    if value.is_null() {
        return Ok(None);
    }
    decode_cid_tag(value).map(Some)
}
