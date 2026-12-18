use neco_atproto_server_core::json::JsonValueExt;
use neco_atproto_server_core::router::DecodeError;
use neco_atproto_xrpc::server::XrpcErrorResponse;
use necoherence::exact_json::JsonValue;

use crate::state::BgsState;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetHostStatusParams {
    pub hostname: String,
}

impl GetHostStatusParams {
    pub fn decode_from_json(value: &JsonValue) -> Result<Self, DecodeError> {
        let hostname = value
            .get("hostname")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| DecodeError("hostname is required".to_owned()))?;
        Ok(Self {
            hostname: hostname.to_owned(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetHostStatusOutput {
    pub hostname: String,
    pub seq: Option<i64>,
    pub account_count: Option<i64>,
    pub status: Option<String>,
}

impl GetHostStatusOutput {
    pub fn encode_to_json(&self) -> JsonValue {
        host_json(
            &self.hostname,
            self.seq,
            self.account_count,
            self.status.as_deref(),
        )
    }
}

pub fn handle(
    state: &BgsState,
    params: GetHostStatusParams,
) -> Result<GetHostStatusOutput, XrpcErrorResponse> {
    let host = state
        .hosts()
        .iter()
        .find(|host| host.url == params.hostname)
        .ok_or_else(|| {
            XrpcErrorResponse::new(
                404,
                Some("HostNotFound".into()),
                Some("host not found".into()),
            )
        })?;

    Ok(GetHostStatusOutput {
        hostname: host.url.clone(),
        seq: None,
        account_count: None,
        status: Some(host.status().to_owned()),
    })
}

pub(crate) fn host_json(
    hostname: &str,
    seq: Option<i64>,
    account_count: Option<i64>,
    status: Option<&str>,
) -> JsonValue {
    let mut fields = vec![("hostname".to_owned(), JsonValue::Str(hostname.to_owned()))];
    if let Some(value) = seq {
        fields.push(("seq".to_owned(), JsonValue::Int((value).into())));
    }
    if let Some(value) = account_count {
        fields.push(("accountCount".to_owned(), JsonValue::Int((value).into())));
    }
    if let Some(value) = status {
        fields.push(("status".to_owned(), JsonValue::Str(value.to_owned())));
    }
    JsonValue::Obj(fields)
}
