//! XRPC error の pure helper。

use neco_atproto_xrpc::server::XrpcErrorResponse;
use necoherence::exact_json::JsonValue;

/// XRPC error を JSON body に変換する。
pub fn xrpc_error_json(err: XrpcErrorResponse) -> (u16, JsonValue) {
    let status = err.status;
    let mut fields: Vec<(String, JsonValue)> = Vec::new();
    if let Some(error) = err.error {
        fields.push(("error".into(), JsonValue::Str(error)));
    }
    if let Some(message) = err.message {
        fields.push(("message".into(), JsonValue::Str(message)));
    }
    (status, JsonValue::Obj(fields))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::JsonValueExt;

    #[test]
    fn error_response_with_all_fields() {
        let err = XrpcErrorResponse {
            status: 400,
            error: Some("InvalidRequest".into()),
            message: Some("bad input".into()),
        };
        let (status, json) = xrpc_error_json(err);
        assert_eq!(status, 400);
        assert_eq!(
            json.get("error"),
            Some(&JsonValue::Str("InvalidRequest".into()))
        );
        assert_eq!(
            json.get("message"),
            Some(&JsonValue::Str("bad input".into()))
        );
    }

    #[test]
    fn error_response_omits_none_fields() {
        let err = XrpcErrorResponse {
            status: 500,
            error: None,
            message: None,
        };
        let (status, json) = xrpc_error_json(err);
        assert_eq!(status, 500);
        assert_eq!(json, JsonValue::Obj(vec![]));
    }
}
