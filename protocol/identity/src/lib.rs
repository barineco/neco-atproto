//! Validated AT Protocol identity documents, resolution and PLC operations.

pub mod did_key;
pub mod document;
mod encoding;
pub mod failure;
pub mod fixture;
pub mod plc;
pub mod plc_directory;
pub mod resolver;
pub mod standard_transport;
pub mod types;

pub use document::decode_did_document;
pub use failure::{IdentityFailure, IdentityFailureKind, IdentityHashFailure};
pub use resolver::{
    IdentityResolver, IdentityTransport, ResolutionEnvironment, ResolutionObservation,
    ResolvingIdentity,
};
pub use standard_transport::{StandardIdentityTransport, IDENTITY_HTTP_BODY_LIMITS};
pub use types::{DidDocument, HandleStatus, IdentityInfo, SourceKind};
