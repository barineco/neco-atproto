//! XRPC ルーティングに必要な変換トレイトを提供する。

use neco_atproto_xrpc::server::{AuthInfo, XrpcErrorResponse};
use necoherence::exact_json::JsonValue;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError(pub String);

impl std::fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for DecodeError {}

/// XRPC method ID からルートパスを生成する。
///
/// 例: `"com.atproto.repo.createRecord"` -> `"/xrpc/com.atproto.repo.createRecord"`
pub fn xrpc_route(method_id: &str) -> String {
    format!("/xrpc/{}", method_id)
}

/// クエリ文字列から型 `P` を構築するトレイト。
pub trait DecodeFromQuery: Sized {
    fn decode_from_query(value: &JsonValue) -> Result<Self, DecodeError>;
}

/// JSON body から型 `I` を構築するトレイト。
pub trait DecodeFromJson: Sized {
    fn decode_from_json(value: &JsonValue) -> Result<Self, DecodeError>;
}

/// 型 `O` を JsonValue にエンコードするトレイト。
pub trait EncodeToJson {
    fn encode_to_json(&self) -> JsonValue;
}

impl EncodeToJson for () {
    fn encode_to_json(&self) -> JsonValue {
        JsonValue::Obj(vec![])
    }
}

/// XRPC ルートを登録するためのトレイト。
pub trait Router<S>: Sized
where
    S: Send + 'static,
{
    fn route_query<P, O, F>(self, method_id: &str, handler: F) -> Self
    where
        P: DecodeFromQuery + Send + 'static,
        O: EncodeToJson + Send + 'static,
        F: Fn(&mut S, P, &AuthInfo) -> Result<O, XrpcErrorResponse> + Clone + Send + Sync + 'static;

    fn route_procedure<P, I, O, F>(self, method_id: &str, handler: F) -> Self
    where
        P: DecodeFromQuery + Send + 'static,
        I: DecodeFromJson + Send + 'static,
        O: EncodeToJson + Send + 'static,
        F: Fn(&mut S, P, I, &AuthInfo) -> Result<O, XrpcErrorResponse>
            + Clone
            + Send
            + Sync
            + 'static;

    fn route_binary_query<P, F>(self, method_id: &str, handler: F) -> Self
    where
        P: DecodeFromQuery + Send + 'static,
        F: Fn(&mut S, P, &AuthInfo) -> Result<(Vec<u8>, &'static str), XrpcErrorResponse>
            + Clone
            + Send
            + Sync
            + 'static;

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
            + 'static;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xrpc_route_prefixes_method_id() {
        assert_eq!(
            xrpc_route("com.atproto.repo.getRecord"),
            "/xrpc/com.atproto.repo.getRecord"
        );
    }

    #[test]
    fn unit_type_encodes_to_empty_object() {
        assert_eq!(().encode_to_json(), JsonValue::Obj(vec![]));
    }
}
