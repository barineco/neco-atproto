#![allow(clippy::result_large_err, clippy::large_enum_variant)]

//! AT Protocol Big Graph Service relay.

pub mod app;
pub mod builder;
pub mod chain_bridge;
pub mod consumer;
pub mod endpoint;
pub mod error;
pub mod relay;
pub mod state;

pub use app::BgsApp;
pub use builder::BgsBuilder;
pub use consumer::BgsConsumerHandler;
pub use error::{BgsCause, BgsFailure, RelayFailure};
pub use neco_atproto_server_core::http_host::{
    stderr_connection_failure_sink, ConnectionFailure, ConnectionFailureSink, ConnectionStage,
};
pub use state::{build_bgs_event_bus, BgsEventBus, BgsState, HostEntry};

#[cfg(test)]
pub(crate) fn test_request() -> neco_atproto::subscription::SubscriptionRequest {
    use neco_atproto::subscription::{SubscribeReposParameters, SubscriptionEndpoint};
    neco_atproto::Client::new()
        .expect("SDK")
        .subscription_request(
            SubscriptionEndpoint::development("ws://127.0.0.1:2583").expect("endpoint"),
            SubscribeReposParameters {
                cursor: None,
                extras: vec![],
            },
        )
        .expect("request")
}
