use crate::error::{XrpcFailure, XrpcFailureKind};
use crate::transport::RawHttpResponse;
use neco_atproto_core::Nsid;

#[derive(Clone, PartialEq, Eq)]
pub struct XrpcResponse {
    operation: Nsid,
    origin: String,
    status: u16,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    media_type: Option<String>,
    observation: RawHttpResponse,
}

impl XrpcResponse {
    pub fn operation(&self) -> &Nsid {
        &self.operation
    }
    pub fn origin(&self) -> &str {
        &self.origin
    }
    pub fn status(&self) -> u16 {
        self.status
    }
    pub fn headers(&self) -> &[(String, Vec<u8>)] {
        &self.headers
    }
    pub fn body(&self) -> &[u8] {
        &self.body
    }
    pub fn media_type(&self) -> Option<&str> {
        self.media_type.as_deref()
    }
    pub fn observation(&self) -> &RawHttpResponse {
        &self.observation
    }
    pub fn decode_json<T: serde::de::DeserializeOwned>(&self) -> Result<T, XrpcFailure> {
        if self.media_type.as_deref() != Some("application/json") {
            return Err(self.decode_failure("JSON media type required"));
        }
        serde_json::from_slice(&self.body).map_err(|cause| {
            self.decode_failure("malformed JSON body")
                .with_codec_cause(cause.to_string())
        })
    }
    pub fn decode_unit(&self) -> Result<(), XrpcFailure> {
        if self.body.is_empty() {
            Ok(())
        } else {
            Err(self.decode_failure("unit body must be empty"))
        }
    }
    pub fn decode_binary(&self, expected_media_type: &str) -> Result<&[u8], XrpcFailure> {
        if self.media_type.as_deref() == Some(expected_media_type) {
            Ok(&self.body)
        } else {
            Err(self.decode_failure("binary media type mismatch"))
        }
    }
    fn decode_failure(&self, condition: &str) -> XrpcFailure {
        XrpcFailure::new(
            XrpcFailureKind::Decode,
            self.operation.as_str(),
            &self.origin,
            condition,
        )
        .observed(self.observation.clone())
        .at("body")
    }
}

impl std::fmt::Debug for XrpcResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XrpcResponse")
            .field("operation", &self.operation)
            .field("origin", &self.origin)
            .field("status", &self.status)
            .field(
                "header_names",
                &self.headers.iter().map(|h| &h.0).collect::<Vec<_>>(),
            )
            .field("body_length", &self.body.len())
            .finish()
    }
}

pub fn decode_response(
    operation: &Nsid,
    origin: &str,
    raw: RawHttpResponse,
) -> Result<XrpcResponse, XrpcFailure> {
    let failure = |kind, condition| {
        XrpcFailure::new(kind, operation.as_str(), origin, condition).observed(raw.clone())
    };
    let status = raw
        .status
        .to_u64()
        .and_then(|value| u16::try_from(value).ok())
        .filter(|status| (100..=599).contains(status))
        .ok_or_else(|| failure(XrpcFailureKind::Decode, "status out of range").at("status"))?;
    let body = raw.body.clone();
    let headers: Vec<(String, Vec<u8>)> = raw
        .headers
        .iter()
        .map(|h| (h.name.clone(), h.value.clone()))
        .collect();
    let content_types: Vec<_> = headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        .collect();
    let media_type = match content_types.as_slice() {
        [] => None,
        [(_, value)] => {
            let text = std::str::from_utf8(value).map_err(|cause| {
                failure(XrpcFailureKind::Decode, "invalid Content-Type")
                    .at("headers.Content-Type")
                    .with_codec_cause(cause.to_string())
            })?;
            let parsed = text.parse::<mime::Mime>().map_err(|cause| {
                failure(XrpcFailureKind::Decode, "invalid Content-Type")
                    .at("headers.Content-Type")
                    .with_codec_cause(cause.to_string())
            })?;
            Some(parsed.essence_str().to_ascii_lowercase())
        }
        _ => {
            return Err(failure(XrpcFailureKind::Decode, "ambiguous Content-Type")
                .at("headers.Content-Type"))
        }
    };
    if !(200..300).contains(&status) {
        if media_type.as_deref() == Some("application/json") {
            let value: serde_json::Value = serde_json::from_slice(&body).map_err(|cause| {
                failure(XrpcFailureKind::Http, "malformed remote JSON")
                    .at("body")
                    .with_codec_cause(cause.to_string())
            })?;
            let error = value.get("error").and_then(|v| v.as_str()).ok_or_else(|| {
                failure(XrpcFailureKind::Http, "remote error field missing").at("body.error")
            })?;
            if error.is_empty()
                || !error.is_ascii()
                || error.bytes().any(|b| b.is_ascii_whitespace())
            {
                return Err(failure(
                    XrpcFailureKind::Http,
                    "remote error must be a nonempty ASCII constant without whitespace",
                )
                .at("body.error"));
            }
            let message = match value.get("message") {
                None => None,
                Some(serde_json::Value::String(v)) => Some(v.clone()),
                _ => {
                    return Err(
                        failure(XrpcFailureKind::Http, "remote message is not a string")
                            .at("body.message"),
                    )
                }
            };
            return Err(failure(XrpcFailureKind::Remote, "remote XRPC error")
                .remote(error.to_owned(), message)
                .at("body.error"));
        }
        return Err(failure(XrpcFailureKind::Http, "non-JSON HTTP failure").at("body"));
    }
    Ok(XrpcResponse {
        operation: operation.clone(),
        origin: origin.to_owned(),
        status,
        headers,
        body,
        media_type,
        observation: raw,
    })
}
