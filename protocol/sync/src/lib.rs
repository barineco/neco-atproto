//! Sync and subscription helpers for ATProto.

pub mod channel;
pub mod coverage;
pub mod decode;
pub mod encode;
pub mod error;
pub mod event_bus;
pub mod event_identity;
pub mod failure;
pub mod helper;
pub mod producer;
#[cfg(feature = "websocket")]
mod resolver;
pub mod stream;
#[cfg(feature = "websocket")]
pub mod websocket;

pub use channel::{UnboundedEventChannel, UnboundedEventReceiver};
pub use coverage::{PdsEventAuthScope, PdsEventCoverage};
pub use decode::split_frame;
pub use encode::{
    build_commit_frame, build_error_frame, build_raw_frame, encode_account_event,
    encode_commit_event, encode_identity_event,
};
#[cfg(feature = "websocket")]
pub use error::{WebSocketCondition, WebSocketFailure, WebSocketHttpEvidence, WebSocketPhase};
pub use event_bus::{
    EventBus, EventBusError, EventChannel, EventChannelError, EventReceiver, ReplayClassification,
    SubscribeReposFrame,
};
pub use event_identity::{
    verify_account_event, verify_identity_event, verify_repository_event,
    verify_repository_event_local, DurableAccountEventReceipt, DurableEventProof,
    DurableEventReceipt, DurableIdentityEventReceipt, PdsDeliveryWitness, PdsEventCursor,
    PdsEventIdentity, PdsEventNamespace, PdsEventProvenance, PdsEventWitness, PdsSourceGeneration,
    PdsSubscriptionWitness,
};
pub use failure::PdsEventFailure;
pub use producer::repo_event_to_wire;
#[cfg(feature = "websocket")]
pub use websocket::{
    RawWebSocketEnd, RawWebSocketReceive, WebSocketCancellation, WebSocketControl,
    WebSocketFrameSource,
};
