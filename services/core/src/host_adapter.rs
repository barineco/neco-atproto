//! first-party host adapter for `neco-server`.

use std::sync::{Arc, Mutex};

use crate::http_host::{
    get,
    http::header::{AUTHORIZATION, CONTENT_TYPE},
    post, App, HostResponse as Response, IntoResponse, MethodRouter, MiddlewareNext, Request,
};
use neco_atproto_xrpc::server::{AuthInfo, XrpcErrorResponse};
use necoherence::exact_json::JsonValue;

use crate::auth::{authorize_bearer_header, TokenValidator};
use crate::context::ServerFailure;
use crate::error::xrpc_error_json;
use crate::router::{xrpc_route, DecodeFromJson, DecodeFromQuery, EncodeToJson, Router};

fn query_to_json(raw: Option<String>) -> JsonValue {
    let Some(query) = raw else {
        return JsonValue::Obj(vec![]);
    };
    let fields: Vec<(String, JsonValue)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            let key = percent_decode(key);
            let value = percent_decode(value);
            Some((key, JsonValue::Str(value)))
        })
        .collect();
    JsonValue::Obj(fields)
}

fn percent_decode(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut bytes = input.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hi = bytes.next().and_then(hex_val);
            let lo = bytes.next().and_then(hex_val);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                let byte = (hi << 4) | lo;
                output.push(byte as char);
            }
        } else if b == b'+' {
            output.push(' ');
        } else {
            output.push(b as char);
        }
    }
    output
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_json_body(bytes: &[u8]) -> Result<JsonValue, XrpcErrorResponse> {
    if bytes.is_empty() {
        return Ok(JsonValue::Obj(vec![]));
    }
    let text = std::str::from_utf8(bytes).map_err(|e| {
        let message = e.to_string();
        XrpcErrorResponse::new(400, Some("InvalidRequest".into()), Some(message)).with_source(e)
    })?;
    necoherence::exact_json::parse_json_text(text).map_err(|e| {
        XrpcErrorResponse::new(400, Some("InvalidRequest".into()), Some(e.to_string()))
    })
}

fn internal_server_error_response() -> Response {
    (
        crate::http_host::http::StatusCode::from_u16(500),
        [(CONTENT_TYPE, "application/json")],
        b"{\"error\":\"InternalServerError\"}".to_vec(),
    )
        .into_response()
}

pub fn json_response_with<E, F>(value: JsonValue, encode: F) -> Result<Response, ServerFailure>
where
    F: FnOnce(&JsonValue) -> Result<String, E>,
    E: std::error::Error + Send + Sync + 'static,
{
    let body = encode(&value).map(String::into_bytes).map_err(|source| {
        ServerFailure::new("json_response_with", "JSON response body").with_source(source)
    })?;
    Ok(([(CONTENT_TYPE, "application/json")], body).into_response())
}

fn json_response(value: JsonValue) -> Response {
    match json_response_with(value, necoherence::semantic_codegen_runtime::encode_json) {
        Ok(response) => response,
        Err(_) => internal_server_error_response(),
    }
}

fn binary_response(body: Vec<u8>, content_type: &'static str) -> Response {
    ([(CONTENT_TYPE, content_type)], body).into_response()
}

pub fn xrpc_error_response_with<E, F>(
    err: XrpcErrorResponse,
    encode: F,
) -> Result<Response, ServerFailure>
where
    F: FnOnce(&JsonValue) -> Result<Vec<u8>, E>,
    E: std::error::Error + Send + Sync + 'static,
{
    let (status, body_json) = xrpc_error_json(err);
    let status = crate::http_host::http::StatusCode::from_u16(status);
    let body = encode(&body_json).map_err(|source| {
        ServerFailure::new("xrpc_error_response_with", "XRPC error body").with_source(source)
    })?;
    Ok((status, [(CONTENT_TYPE, "application/json")], body).into_response())
}

pub fn xrpc_error_response(err: XrpcErrorResponse) -> Response {
    match xrpc_error_response_with(err, |value| {
        necoherence::semantic_codegen_runtime::encode_json(value).map(String::into_bytes)
    }) {
        Ok(response) => response,
        Err(_) => internal_server_error_response(),
    }
}

fn dispatch_query<S, P, O, F>(
    state: &mut S,
    auth: &AuthInfo,
    raw_query: Option<String>,
    handler: &F,
) -> Response
where
    P: DecodeFromQuery + Send + 'static,
    O: EncodeToJson + Send + 'static,
    F: Fn(&mut S, P, &AuthInfo) -> Result<O, XrpcErrorResponse> + Clone + Send + Sync + 'static,
{
    let params_json = query_to_json(raw_query);
    let params = match P::decode_from_query(&params_json) {
        Ok(params) => params,
        Err(error) => {
            let message = error.to_string();
            return xrpc_error_response(
                XrpcErrorResponse::new(400, Some("InvalidRequest".into()), Some(message))
                    .with_source(error),
            );
        }
    };
    match handler(state, params, auth) {
        Ok(output) => json_response(output.encode_to_json()),
        Err(error) => xrpc_error_response(error),
    }
}

fn dispatch_procedure<S, P, I, O, F>(
    state: &mut S,
    auth: &AuthInfo,
    raw_query: Option<String>,
    body: &[u8],
    handler: &F,
) -> Response
where
    P: DecodeFromQuery + Send + 'static,
    I: DecodeFromJson + Send + 'static,
    O: EncodeToJson + Send + 'static,
    F: Fn(&mut S, P, I, &AuthInfo) -> Result<O, XrpcErrorResponse> + Clone + Send + Sync + 'static,
{
    let params_json = query_to_json(raw_query);
    let params = match P::decode_from_query(&params_json) {
        Ok(params) => params,
        Err(error) => {
            let message = error.to_string();
            return xrpc_error_response(
                XrpcErrorResponse::new(400, Some("InvalidRequest".into()), Some(message))
                    .with_source(error),
            );
        }
    };
    let body_json = match parse_json_body(body) {
        Ok(json) => json,
        Err(error) => return xrpc_error_response(error),
    };
    let input = match I::decode_from_json(&body_json) {
        Ok(input) => input,
        Err(error) => {
            let message = error.to_string();
            return xrpc_error_response(
                XrpcErrorResponse::new(400, Some("InvalidRequest".into()), Some(message))
                    .with_source(error),
            );
        }
    };
    match handler(state, params, input, auth) {
        Ok(output) => json_response(output.encode_to_json()),
        Err(error) => xrpc_error_response(error),
    }
}

fn dispatch_binary_query<S, P, F>(
    state: &mut S,
    auth: &AuthInfo,
    raw_query: Option<String>,
    handler: &F,
) -> Response
where
    P: DecodeFromQuery + Send + 'static,
    F: Fn(&mut S, P, &AuthInfo) -> Result<(Vec<u8>, &'static str), XrpcErrorResponse>
        + Clone
        + Send
        + Sync
        + 'static,
{
    let params_json = query_to_json(raw_query);
    let params = match P::decode_from_query(&params_json) {
        Ok(params) => params,
        Err(error) => {
            let message = error.to_string();
            return xrpc_error_response(
                XrpcErrorResponse::new(400, Some("InvalidRequest".into()), Some(message))
                    .with_source(error),
            );
        }
    };
    match handler(state, params, auth) {
        Ok((body, content_type)) => binary_response(body, content_type),
        Err(error) => xrpc_error_response(error),
    }
}

fn dispatch_binary_procedure<S, F>(
    state: &mut S,
    auth: &AuthInfo,
    body: Vec<u8>,
    content_type: &str,
    handler: &F,
) -> Response
where
    F: Fn(&mut S, Vec<u8>, &str, &AuthInfo) -> Result<(Vec<u8>, &'static str), XrpcErrorResponse>
        + Clone
        + Send
        + Sync
        + 'static,
{
    match handler(state, body, content_type, auth) {
        Ok((body, response_content_type)) => binary_response(body, response_content_type),
        Err(error) => xrpc_error_response(error),
    }
}

pub async fn bearer_auth<S>(
    validator: Arc<dyn TokenValidator>,
    mut request: Request,
    next: MiddlewareNext<S>,
) -> Response
where
    S: Clone + Send + Sync + 'static,
{
    let header = request.headers().get(AUTHORIZATION);
    let Some(header) = header else {
        request.extensions_mut().insert(AuthInfo::anonymous());
        return next.run(request).await;
    };

    match authorize_bearer_header(validator.as_ref(), Some(header)) {
        Ok(auth_info) => {
            request.extensions_mut().insert(auth_info);
            next.run(request).await
        }
        Err(err) => xrpc_error_response(err),
    }
}

pub fn query_handler<S, P, O, F>(handler: F) -> MethodRouter<Arc<Mutex<S>>>
where
    S: Send + 'static,
    P: DecodeFromQuery + Send + 'static,
    O: EncodeToJson + Send + 'static,
    F: Fn(&mut S, P, &AuthInfo) -> Result<O, XrpcErrorResponse> + Clone + Send + Sync + 'static,
{
    get(move |request: Request, state: Arc<Mutex<S>>| {
        let handler = handler.clone();
        async move {
            let auth = match request.extensions().get::<AuthInfo>().cloned() {
                Some(auth) => auth,
                None => {
                    return xrpc_error_response(XrpcErrorResponse::new(
                        500,
                        Some("InternalError".into()),
                        Some("missing auth info".into()),
                    ));
                }
            };
            let raw_query = request.raw_query().map(str::to_owned);
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            dispatch_query::<S, P, O, F>(&mut state, &auth, raw_query, &handler)
        }
    })
}

pub fn procedure_handler<S, P, I, O, F>(handler: F) -> MethodRouter<Arc<Mutex<S>>>
where
    S: Send + 'static,
    P: DecodeFromQuery + Send + 'static,
    I: DecodeFromJson + Send + 'static,
    O: EncodeToJson + Send + 'static,
    F: Fn(&mut S, P, I, &AuthInfo) -> Result<O, XrpcErrorResponse> + Clone + Send + Sync + 'static,
{
    post(move |request: Request, state: Arc<Mutex<S>>| {
        let handler = handler.clone();
        async move {
            let auth = match request.extensions().get::<AuthInfo>().cloned() {
                Some(auth) => auth,
                None => {
                    return xrpc_error_response(XrpcErrorResponse::new(
                        500,
                        Some("InternalError".into()),
                        Some("missing auth info".into()),
                    ));
                }
            };
            let raw_query = request.raw_query().map(str::to_owned);
            let body = request.into_body();
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            dispatch_procedure::<S, P, I, O, F>(&mut state, &auth, raw_query, &body, &handler)
        }
    })
}

pub fn binary_query_handler<S, P, F>(handler: F) -> MethodRouter<Arc<Mutex<S>>>
where
    S: Send + 'static,
    P: DecodeFromQuery + Send + 'static,
    F: Fn(&mut S, P, &AuthInfo) -> Result<(Vec<u8>, &'static str), XrpcErrorResponse>
        + Clone
        + Send
        + Sync
        + 'static,
{
    get(move |request: Request, state: Arc<Mutex<S>>| {
        let handler = handler.clone();
        async move {
            let auth = match request.extensions().get::<AuthInfo>().cloned() {
                Some(auth) => auth,
                None => {
                    return xrpc_error_response(XrpcErrorResponse::new(
                        500,
                        Some("InternalError".into()),
                        Some("missing auth info".into()),
                    ));
                }
            };
            let raw_query = request.raw_query().map(str::to_owned);
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            dispatch_binary_query::<S, P, F>(&mut state, &auth, raw_query, &handler)
        }
    })
}

pub fn binary_procedure_handler<S, F>(handler: F) -> MethodRouter<Arc<Mutex<S>>>
where
    S: Send + 'static,
    F: Fn(&mut S, Vec<u8>, &str, &AuthInfo) -> Result<(Vec<u8>, &'static str), XrpcErrorResponse>
        + Clone
        + Send
        + Sync
        + 'static,
{
    post(move |request: Request, state: Arc<Mutex<S>>| {
        let handler = handler.clone();
        async move {
            let auth = match request.extensions().get::<AuthInfo>().cloned() {
                Some(auth) => auth,
                None => {
                    return xrpc_error_response(XrpcErrorResponse::new(
                        500,
                        Some("InternalError".into()),
                        Some("missing auth info".into()),
                    ));
                }
            };
            let content_type = request
                .headers()
                .get(CONTENT_TYPE)
                .map(str::to_owned)
                .unwrap_or_else(|| "application/octet-stream".to_owned());
            let body = request.into_body();
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            dispatch_binary_procedure::<S, F>(&mut state, &auth, body, &content_type, &handler)
        }
    })
}

impl<S> Router<S> for App<Arc<Mutex<S>>>
where
    S: Send + 'static,
{
    fn route_query<P, O, F>(self, method_id: &str, handler: F) -> Self
    where
        P: DecodeFromQuery + Send + 'static,
        O: EncodeToJson + Send + 'static,
        F: Fn(&mut S, P, &AuthInfo) -> Result<O, XrpcErrorResponse> + Clone + Send + Sync + 'static,
    {
        self.route(&xrpc_route(method_id), query_handler(handler))
    }

    fn route_procedure<P, I, O, F>(self, method_id: &str, handler: F) -> Self
    where
        P: DecodeFromQuery + Send + 'static,
        I: DecodeFromJson + Send + 'static,
        O: EncodeToJson + Send + 'static,
        F: Fn(&mut S, P, I, &AuthInfo) -> Result<O, XrpcErrorResponse>
            + Clone
            + Send
            + Sync
            + 'static,
    {
        self.route(&xrpc_route(method_id), procedure_handler(handler))
    }

    fn route_binary_query<P, F>(self, method_id: &str, handler: F) -> Self
    where
        P: DecodeFromQuery + Send + 'static,
        F: Fn(&mut S, P, &AuthInfo) -> Result<(Vec<u8>, &'static str), XrpcErrorResponse>
            + Clone
            + Send
            + Sync
            + 'static,
    {
        self.route(&xrpc_route(method_id), binary_query_handler(handler))
    }

    fn route_binary_procedure<F>(self, method_id: &str, handler: F) -> Self
    where
        F: Fn(
                &mut S,
                Vec<u8>,
                &str,
                &AuthInfo,
            ) -> Result<(Vec<u8>, &'static str), XrpcErrorResponse>
            + Clone
            + Send
            + Sync
            + 'static,
    {
        self.route(&xrpc_route(method_id), binary_procedure_handler(handler))
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use neco_atproto_xrpc::server::XrpcErrorResponse;
    use necoherence::exact_json::JsonValue;

    use super::{json_response_with, xrpc_error_response_with};

    #[test]
    fn xrpc_error_response_failure_keeps_serde_source() {
        let err =
            XrpcErrorResponse::new(400, Some("InvalidRequest".into()), Some("bad input".into()));
        let failure =
            xrpc_error_response_with(err, |_value| serde_json::from_str::<Vec<u8>>("not-json"))
                .err()
                .expect("xrpc_error_response_with must fail");
        assert_eq!(failure.condition(), "XRPC error body");
        assert!(failure
            .source()
            .and_then(|source| source.downcast_ref::<serde_json::Error>())
            .is_some());
    }

    #[test]
    #[allow(clippy::result_large_err)]
    fn core_json_response_failure_keeps_encoder_source() {
        let failure = json_response_with(JsonValue::Null, |_value| {
            Err(necoherence::exact_json::NumberFailure::Malformed)
        })
        .err()
        .expect("json_response_with must fail");
        assert_eq!(failure.condition(), "JSON response body");
        assert!(failure
            .source()
            .and_then(|source| source.downcast_ref::<necoherence::exact_json::NumberFailure>())
            .is_some());
    }
}
