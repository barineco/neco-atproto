use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use crate::error::BgsFailure;
use neco_atproto::subscription::{SubscriptionControl, SubscriptionRequest};
use neco_atproto_datum::MstIndexStore;
use neco_atproto_server_core::auth::TokenValidator;
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::http_host::{
    http::{self, header},
    App as Router, IntoResponse, Request, Response, WebSocketUpgrade,
};
use neco_atproto_server_core::router::DecodeError;
use neco_atproto_server_core::{bearer_auth, xrpc_error_response, xrpc_route};
use neco_atproto_xrpc::server::{AuthInfo, XrpcErrorResponse};
use necoherence::exact_json::JsonValue;

use crate::app::BgsApp;
use crate::consumer::{run_consumer, BgsConsumerHandler};
use crate::endpoint::get_host_status::GetHostStatusParams;
use crate::endpoint::list_hosts::ListHostsParams;
use crate::state::{build_bgs_event_bus, BgsState, HostEntry};

const DEFAULT_EVENT_BUS_CAPACITY: usize = 1024;

pub struct BgsBuilder {
    request: SubscriptionRequest,
    event_bus_capacity: usize,
    hosts: Vec<HostEntry>,
    datum_index: Option<Arc<Mutex<MstIndexStore>>>,
}

impl BgsBuilder {
    pub fn new(request: SubscriptionRequest) -> Self {
        Self {
            request,
            event_bus_capacity: DEFAULT_EVENT_BUS_CAPACITY,
            hosts: Vec::new(),
            datum_index: None,
        }
    }

    pub fn subscription_request(&self) -> &SubscriptionRequest {
        &self.request
    }

    pub fn event_bus_capacity(mut self, capacity: usize) -> Self {
        self.event_bus_capacity = capacity;
        self
    }

    pub fn with_host(mut self, url: impl Into<String>, did: impl Into<String>) -> Self {
        self.hosts.push(HostEntry {
            did: did.into(),
            url: url.into(),
            active: true,
        });
        self
    }

    pub fn with_datum_index(mut self, datum_index: Arc<Mutex<MstIndexStore>>) -> Self {
        self.datum_index = Some(datum_index);
        self
    }

    #[cfg(test)]
    pub(crate) fn datum_index_enabled(&self) -> bool {
        self.datum_index.is_some()
    }

    pub fn build(&self) -> BgsState {
        let bus = Arc::new(build_bgs_event_bus(self.event_bus_capacity));
        BgsState::new(bus, self.hosts.clone(), self.datum_index.clone())
    }

    pub fn start_consumer(
        &self,
        bus: Arc<crate::state::BgsEventBus>,
        control: SubscriptionControl,
    ) -> JoinHandle<Result<(), BgsFailure>> {
        let request = self.request.clone();
        let handler = BgsConsumerHandler::new(bus, self.datum_index.clone());
        std::thread::spawn(move || run_consumer(request, control, handler))
    }

    pub fn build_app(&self) -> BgsApp {
        self.build_app_with_state().0
    }

    pub fn build_app_with_state(&self) -> (BgsApp, Arc<BgsState>) {
        let state = Arc::new(self.build());
        let router = self.build_router(state.clone());
        (BgsApp::new(router), state)
    }

    pub fn build_router(&self, state: Arc<BgsState>) -> Router<Arc<BgsState>> {
        let mut router = Router::new(state).route(
            &xrpc_route("com.atproto.sync.subscribeRepos"),
            neco_atproto_server_core::http_host::any(
                move |request: Request, state: Arc<BgsState>| async move {
                    let ws = match WebSocketUpgrade::from_request(&request) {
                        Some(ws) => ws,
                        None => {
                            return (http::StatusCode::BAD_REQUEST, "websocket upgrade required")
                                .into_response()
                        }
                    };
                    let bus = state.event_bus().clone();
                    let raw = request.raw_query().map(str::to_owned);
                    let cursor = raw
                        .as_deref()
                        .and_then(|query| query_param(query, "cursor"))
                        .and_then(|cursor| cursor.parse().ok());

                    ws.on_upgrade(move |socket| async move {
                        crate::relay::run(socket, bus, cursor).await
                    })
                },
            ),
        );

        router = router.route(
            &xrpc_route("com.atproto.sync.listHosts"),
            neco_atproto_server_core::http_host::get(
                move |request: Request, state: Arc<BgsState>| async move {
                    let params = match decode_query_params(
                        request.raw_query(),
                        ListHostsParams::decode_from_json,
                    ) {
                        Ok(params) => params,
                        Err(err) => return xrpc_error_response(err),
                    };
                    match crate::endpoint::list_hosts::handle(&state, params) {
                        Ok(output) => json_response(output.encode_to_json()),
                        Err(err) => xrpc_error_response(err),
                    }
                },
            ),
        );
        router = router.route(
            &xrpc_route("com.atproto.sync.getHostStatus"),
            neco_atproto_server_core::http_host::get(
                move |request: Request, state: Arc<BgsState>| async move {
                    let params = match decode_query_params(
                        request.raw_query(),
                        GetHostStatusParams::decode_from_json,
                    ) {
                        Ok(params) => params,
                        Err(err) => return xrpc_error_response(err),
                    };
                    match crate::endpoint::get_host_status::handle(&state, params) {
                        Ok(output) => json_response(output.encode_to_json()),
                        Err(err) => xrpc_error_response(err),
                    }
                },
            ),
        );

        let validator: Arc<dyn TokenValidator> = Arc::new(BgsTokenValidator);
        router.layer(neco_atproto_server_core::http_host::from_fn_with_state(
            validator,
            bearer_auth,
        ))
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let mut iter = pair.splitn(2, '=');
        let k = iter.next()?;
        if k == key {
            return Some(percent_decode(iter.next().unwrap_or("")));
        }
    }
    None
}

fn decode_query_params<P>(
    raw_query: Option<&str>,
    decode: fn(&JsonValue) -> Result<P, DecodeError>,
) -> Result<P, XrpcErrorResponse> {
    let params = query_to_json(raw_query);
    decode(&params).map_err(|error| {
        let message = error.to_string();
        XrpcErrorResponse::new(400, Some("InvalidRequest".into()), Some(message)).with_source(error)
    })
}

fn query_to_json(raw_query: Option<&str>) -> JsonValue {
    let Some(query) = raw_query else {
        return JsonValue::Obj(vec![]);
    };
    let fields = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            let key = percent_decode(key);
            let value = percent_decode(value);
            Some((key.clone(), query_value_to_json(&key, &value)))
        })
        .collect();
    JsonValue::Obj(fields)
}

fn query_value_to_json(key: &str, value: &str) -> JsonValue {
    if key == "limit" {
        if let Ok(integer) = value.parse::<i64>() {
            return JsonValue::Int((integer).into());
        }
    }
    JsonValue::Str(value.to_owned())
}

fn percent_decode(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut bytes = input.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let hi = bytes.next().and_then(hex_val);
            let lo = bytes.next().and_then(hex_val);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                output.push(((hi << 4) | lo) as char);
            }
        } else if byte == b'+' {
            output.push(' ');
        } else {
            output.push(byte as char);
        }
    }
    output
}

fn hex_val(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn json_response_with<E, F>(
    value: necoherence::exact_json::JsonValue,
    encode: F,
) -> Result<Response, ServerFailure>
where
    F: FnOnce(&necoherence::exact_json::JsonValue) -> Result<Vec<u8>, E>,
    E: std::error::Error + Send + Sync + 'static,
{
    let bytes = encode(&value).map_err(|source| {
        ServerFailure::new("json_response_with", "JSON response body").with_source(source)
    })?;
    Ok(([(header::CONTENT_TYPE, "application/json")], bytes).into_response())
}

fn json_response(value: necoherence::exact_json::JsonValue) -> Response {
    match json_response_with(value, |value| {
        necoherence::semantic_codegen_runtime::encode_json(value).map(String::into_bytes)
    }) {
        Ok(response) => response,
        Err(_) => (
            http::StatusCode::from_u16(500),
            [(header::CONTENT_TYPE, "application/json")],
            b"{\"error\":\"InternalServerError\"}".to_vec(),
        )
            .into_response(),
    }
}

struct BgsTokenValidator;

impl TokenValidator for BgsTokenValidator {
    fn validate(&self, _token: &str) -> Result<AuthInfo, XrpcErrorResponse> {
        Err(XrpcErrorResponse::new(
            401,
            Some("InvalidToken".into()),
            Some("token validation is not configured".into()),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use neco_atproto_datum::MstIndexStore;

    use super::BgsBuilder;

    #[test]
    fn builder_builds_state() {
        let state = BgsBuilder::new(crate::test_request())
            .event_bus_capacity(8)
            .build();

        assert_eq!(state.event_bus().history_len(), 0);
        assert!(state.hosts().is_empty());
    }

    #[test]
    fn build_app_with_state_returns_arc_state_without_mutex() {
        let (_app, state) = BgsBuilder::new(crate::test_request()).build_app_with_state();

        let _: Arc<crate::BgsState> = state.clone();
        assert_eq!(state.event_bus().history_len(), 0);
    }

    #[test]
    fn builder_can_enable_datum_index_stub() {
        let builder = BgsBuilder::new(crate::test_request())
            .with_datum_index(Arc::new(std::sync::Mutex::new(MstIndexStore::new())));

        assert!(builder.datum_index_enabled());
    }
}
