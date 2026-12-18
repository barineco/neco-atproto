// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto::{
    adapter::{self, AdapterRuntimeFailure, Codec, Context, DecodedValue},
    goals::{GoalInputs, GoalResponse, RecipeId},
    lexicon, permission,
    stream::{
        decode_frame, decode_message, message_seq, MessageFailure, RawStreamFrame, StreamMessage,
        SubscribeReposMessage,
    },
    wire::{decode_output, ResponseKind, WireBody, WireFailure},
    AtprotoClient, BinaryOutput, Client, ClientFailure, ClientSessionFailureKind, ExecutionContext,
    ExecutionEvidence, ExecutionPhase, HttpUrl, HttpUrlFailure, InputBody, OperationInput,
    OperationOutput, OperationResponse, OperationSelection, ResponseShapeFailure, SdkCause,
    SdkFailure, SdkFailureKind, Session, SubscriptionEndpoint, SubscriptionRequest,
    TypedOperationResponse,
};
use neco_atproto_xrpc::OperationExecutor;
use necoherence::exact_json::JsonValue;
use std::error::Error;

#[test]
#[allow(clippy::type_complexity)]
fn public_surface_signatures_and_boundaries_match() {
    let _new_client: fn(String) -> Result<AtprotoClient, ClientFailure> = AtprotoClient::new;
    let _call: fn(
        &AtprotoClient,
        &str,
        Option<JsonValue>,
        Option<JsonValue>,
    ) -> Result<Option<JsonValue>, ClientFailure> = AtprotoClient::call;
    let _call_with_executor: fn(
        &AtprotoClient,
        &str,
        Option<JsonValue>,
        Option<JsonValue>,
        &mut dyn OperationExecutor,
    ) -> Result<Option<JsonValue>, ClientFailure> = AtprotoClient::call_with_executor;
    let _get_profile: fn(
        &AtprotoClient,
        &str,
    ) -> Result<
        lexicon::app_bsky_actor_getProfile__defs_main_output_schema,
        ClientFailure,
    > = AtprotoClient::get_profile;
    let _get_profile_with: fn(
        &AtprotoClient,
        &str,
        &mut dyn OperationExecutor,
    ) -> Result<
        lexicon::app_bsky_actor_getProfile__defs_main_output_schema,
        ClientFailure,
    > = AtprotoClient::get_profile_with_executor;
    let _get_timeline: fn(
        &AtprotoClient,
        Option<u64>,
        Option<&str>,
    ) -> Result<
        lexicon::app_bsky_feed_getTimeline__defs_main_output_schema,
        ClientFailure,
    > = AtprotoClient::get_timeline;
    let _get_timeline_with: fn(
        &AtprotoClient,
        Option<u64>,
        Option<&str>,
        &mut dyn OperationExecutor,
    ) -> Result<
        lexicon::app_bsky_feed_getTimeline__defs_main_output_schema,
        ClientFailure,
    > = AtprotoClient::get_timeline_with_executor;
    let _create_post: fn(
        &AtprotoClient,
        &str,
        Option<&str>,
    ) -> Result<
        lexicon::com_atproto_repo_createRecord__defs_main_output_schema,
        ClientFailure,
    > = AtprotoClient::create_post;
    let _create_post_with: fn(
        &AtprotoClient,
        &str,
        Option<&str>,
        &mut dyn OperationExecutor,
    ) -> Result<
        lexicon::com_atproto_repo_createRecord__defs_main_output_schema,
        ClientFailure,
    > = AtprotoClient::create_post_with_executor;
    let _get_post_thread: fn(
        &AtprotoClient,
        &str,
        Option<u64>,
    ) -> Result<
        lexicon::app_bsky_feed_getPostThread__defs_main_output_schema,
        ClientFailure,
    > = AtprotoClient::get_post_thread;
    let _get_post_thread_with: fn(
        &AtprotoClient,
        &str,
        Option<u64>,
        &mut dyn OperationExecutor,
    ) -> Result<
        lexicon::app_bsky_feed_getPostThread__defs_main_output_schema,
        ClientFailure,
    > = AtprotoClient::get_post_thread_with_executor;
    let _login: for<'a> fn(
        &'a mut AtprotoClient,
        &str,
        &str,
    ) -> Result<&'a Session, ClientFailure> = AtprotoClient::login;
    let _login_with: for<'a> fn(
        &'a mut AtprotoClient,
        &str,
        &str,
        &mut dyn OperationExecutor,
    ) -> Result<&'a Session, ClientFailure> = AtprotoClient::login_with_executor;
    let _run_recipe: fn(
        &mut AtprotoClient,
        RecipeId,
        GoalInputs,
    ) -> Result<GoalResponse, ClientFailure> = AtprotoClient::run_recipe;

    let _decode_output: for<'a> fn(
        &'a Context,
        &'a str,
        Option<&'a str>,
        &'a [u8],
    ) -> Result<WireBody<'a, DecodedValue>, WireFailure> = decode_output;
    let _response_kind: fn(&WireFailure) -> Option<ResponseKind> = WireFailure::response_kind;
    let _codec_decode_value: fn(
        &Codec,
        &Context,
        JsonValue,
    ) -> Result<DecodedValue, AdapterRuntimeFailure> = Codec::decode_value;
    let _decoded_json: fn(&DecodedValue) -> &JsonValue = DecodedValue::json;
    let _decoded_into_json: fn(DecodedValue) -> JsonValue = DecodedValue::into_json;

    let _execute: fn(
        &Client,
        OperationSelection,
        OperationInput<'_>,
        &mut ExecutionContext<'_>,
    ) -> Result<OperationResponse, SdkFailure> = Client::execute;
    let _project_profile: fn(
        &Client,
        OperationResponse,
        fn(
            DecodedValue,
        ) -> Result<
            lexicon::app_bsky_actor_getProfile__defs_main_output_schema,
            AdapterRuntimeFailure,
        >,
    ) -> Result<
        TypedOperationResponse<lexicon::app_bsky_actor_getProfile__defs_main_output_schema>,
        SdkFailure,
    > = Client::project;
    let _extract_profile: fn(
        DecodedValue,
    ) -> Result<
        lexicon::app_bsky_actor_getProfile__defs_main_output_schema,
        AdapterRuntimeFailure,
    > = adapter::extract;
    let _project_empty: fn(
        &Client,
        OperationResponse,
    ) -> Result<TypedOperationResponse<()>, SdkFailure> = Client::project_empty;
    let _project_binary: fn(
        &Client,
        OperationResponse,
    ) -> Result<TypedOperationResponse<BinaryOutput>, SdkFailure> = Client::project_binary;

    let _decode_frame: fn(&[u8]) -> Result<RawStreamFrame<'_>, neco_atproto::DecodeFailure> =
        decode_frame;
    let _decode_message: for<'a> fn(
        &Context,
        &RawStreamFrame<'a>,
    ) -> Result<StreamMessage<'a>, MessageFailure> = decode_message;
    let _message_seq: fn(&SubscribeReposMessage) -> Option<i64> = message_seq;
    let _stream_seq: fn(&StreamMessage<'static>) -> Option<i64> = StreamMessage::seq;

    let _shape_op: fn(&ResponseShapeFailure) -> &str = ResponseShapeFailure::operation;
    let _shape_kind: fn(&ResponseShapeFailure) -> ResponseKind = ResponseShapeFailure::kind;
    let _shape_source: fn(&ResponseShapeFailure) -> Option<&(dyn Error + 'static)> =
        ResponseShapeFailure::source;

    let _decode_generated_exact_json: fn(
        &permission::ExactJson,
    ) -> Result<
        permission::ExactJson,
        permission::PermissionFailure,
    > = permission::decode_generated_exact_json;

    let _http_url_parse: fn(&str) -> Result<HttpUrl, HttpUrlFailure> = HttpUrl::parse;
    let _http_url_as_str: fn(&HttpUrl) -> &str = HttpUrl::as_str;
    let _subscription_as_url: fn(&SubscriptionEndpoint) -> &HttpUrl = SubscriptionEndpoint::as_url;
    let _subscription_upgrade_url: fn(&SubscriptionRequest) -> HttpUrl =
        SubscriptionRequest::upgrade_url;
    let _binding_resource: fn(&neco_atproto::credentials::StoredSessionBinding) -> &HttpUrl =
        neco_atproto::credentials::StoredSessionBinding::resource;
    let _stored_bearer: fn(
        neco_atproto_core::Did,
        HttpUrl,
        String,
        Option<String>,
    ) -> Result<
        neco_atproto::credentials::StoredSession,
        neco_atproto::oauth::OAuthFailure,
    > = neco_atproto::credentials::StoredSession::bearer;
    let _stored_bearer_refresh: fn(
        neco_atproto_core::Did,
        HttpUrl,
        String,
        neco_atproto::credentials::RefreshState,
    ) -> Result<
        neco_atproto::credentials::StoredSession,
        neco_atproto::oauth::OAuthFailure,
    > = neco_atproto::credentials::StoredSession::bearer_with_refresh_state;
    let _oauth_hosted: fn(
        neco_atproto::oauth::OAuthNetwork,
        HttpUrl,
        HttpUrl,
        Vec<String>,
    ) -> Result<
        neco_atproto::oauth::OAuthClient,
        neco_atproto::oauth::OAuthFailure,
    > = neco_atproto::oauth::OAuthClient::hosted;
    let _oauth_resource_new: fn(
        neco_atproto::oauth::OAuthNetwork,
        &str,
        HttpUrl,
        Vec<(String, String)>,
        Vec<u8>,
    ) -> Result<
        neco_atproto::oauth::OAuthResourceRequest,
        neco_atproto::oauth::OAuthFailure,
    > = neco_atproto::oauth::OAuthResourceRequest::new;
    let _nonce_from_origin: fn(
        &str,
        neco_atproto::oauth::DpopNonceNamespace,
    )
        -> Result<neco_atproto::oauth::store::NonceKey, HttpUrlFailure> =
        neco_atproto::oauth::store::NonceKey::from_origin_str;

    let _ = (
        ResponseKind::ContentType.as_str(),
        ResponseKind::Utf8.as_str(),
        ResponseKind::Syntax.as_str(),
        ResponseKind::Schema.as_str(),
        ClientSessionFailureKind::Schema,
        ExecutionPhase::Response,
        SdkFailureKind::Wire,
        InputBody::Empty,
        OperationOutput::Empty,
    );
    let _accept_cause = |_: SdkCause, _: ExecutionEvidence| {};
    let _accept_failure = |failure: ClientFailure| {
        if let ClientFailure::ResponseShape(shape) = failure {
            let _: &str = shape.operation();
            let _: ResponseKind = shape.kind();
            let _: Option<&(dyn Error + 'static)> = shape.source();
        }
    };
}
