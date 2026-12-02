use neco_atproto_server_core::json::JsonValueExt;
use neco_atproto_server_core::router::DecodeError;
use neco_atproto_xrpc::server::XrpcErrorResponse;
use necoherence::exact_json::JsonValue;

use crate::state::BgsState;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListHostsParams {
    pub limit: Option<i64>,
    pub cursor: Option<String>,
}

impl ListHostsParams {
    pub fn decode_from_json(value: &JsonValue) -> Result<Self, DecodeError> {
        let limit = value
            .get("limit")
            .map(|value| {
                value
                    .as_u64()
                    .ok_or_else(|| DecodeError("limit must be a non-negative integer".to_owned()))
                    .and_then(|number| {
                        i64::try_from(number).map_err(|error| DecodeError(error.to_string()))
                    })
            })
            .transpose()?;
        let cursor = value
            .get("cursor")
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| DecodeError("cursor must be a string".to_owned()))
            })
            .transpose()?;
        Ok(Self { limit, cursor })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListHostsOutput {
    pub cursor: Option<String>,
    pub hosts: Vec<ListHostsHost>,
}

impl ListHostsOutput {
    pub fn encode_to_json(&self) -> JsonValue {
        let mut fields = vec![(
            "hosts".to_owned(),
            JsonValue::Arr(
                self.hosts
                    .iter()
                    .map(ListHostsHost::encode_to_json)
                    .collect(),
            ),
        )];
        if let Some(cursor) = &self.cursor {
            fields.push(("cursor".to_owned(), JsonValue::Str(cursor.clone())));
        }
        JsonValue::Obj(fields)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListHostsHost {
    pub hostname: String,
    pub seq: Option<i64>,
    pub account_count: Option<i64>,
    pub status: Option<String>,
}

impl ListHostsHost {
    fn encode_to_json(&self) -> JsonValue {
        super::get_host_status::host_json(
            &self.hostname,
            self.seq,
            self.account_count,
            self.status.as_deref(),
        )
    }
}

pub fn handle(
    state: &BgsState,
    params: ListHostsParams,
) -> Result<ListHostsOutput, XrpcErrorResponse> {
    let limit = params.limit.unwrap_or(100).clamp(1, 100) as usize;
    let hosts = state
        .hosts()
        .iter()
        .filter(|host| {
            params
                .cursor
                .as_ref()
                .is_none_or(|cursor| host.url.as_str() > cursor.as_str())
        })
        .take(limit)
        .map(host_to_output)
        .collect();
    Ok(ListHostsOutput {
        cursor: None,
        hosts,
    })
}

fn host_to_output(host: &crate::state::HostEntry) -> ListHostsHost {
    ListHostsHost {
        hostname: host.url.clone(),
        seq: None,
        account_count: None,
        status: Some(host.status().to_owned()),
    }
}
