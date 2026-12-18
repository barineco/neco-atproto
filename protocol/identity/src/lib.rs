//! Validated AT Protocol identity documents, resolution and PLC operations.

pub mod did_key;
pub mod document;
pub mod ecdsa_signature;
mod encoding;
pub mod failure;
pub mod fixture;
pub mod plc;
pub mod plc_directory;
pub mod resolver;
pub mod standard_transport;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod types;

pub use did_key::{CurveFailure, DidKeyVerifyFailure, KeyAlgorithm, ParsedDidKey, SRule, Scalar};
pub use document::decode_did_document;
pub use ecdsa_signature::{EcdsaSignature, SignatureLength};
pub use failure::{IdentityFailure, IdentityFailureKind, IdentityHashFailure, Witness};
pub use resolver::{
    IdentityResolver, IdentityTransport, ResolutionEnvironment, ResolutionObservation,
    ResolvingIdentity,
};
pub use standard_transport::{StandardIdentityTransport, IDENTITY_HTTP_BODY_LIMITS};
pub use types::{DidDocument, HandleStatus, IdentityInfo, SourceKind};
