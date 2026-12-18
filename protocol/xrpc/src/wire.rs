use crate::error::{XrpcFailure, XrpcFailureKind};
use crate::request::{QueryValue, XrpcBody, XrpcMethod, XrpcRequest};
use crate::transport::{HttpWireInstruction, RawHeaderField};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrpcOrigin(url::Url);

impl XrpcOrigin {
    pub fn parse(endpoint: &str) -> Result<Self, XrpcFailure> {
        Self::parse_for(endpoint, "")
    }

    pub fn parse_for(endpoint: &str, operation: &str) -> Result<Self, XrpcFailure> {
        let url = url::Url::parse(endpoint).map_err(|cause| {
            XrpcFailure::new(
                XrpcFailureKind::Input,
                operation,
                "endpoint-input",
                "invalid endpoint URL",
            )
            .with_url_parse_error(cause)
        })?;
        let origin = if url.host_str().is_some() {
            url.origin().ascii_serialization()
        } else {
            "endpoint-input".to_owned()
        };
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(XrpcFailure::new(
                XrpcFailureKind::Input,
                operation,
                &origin,
                "origin-only endpoint required",
            ));
        }
        Ok(Self(url))
    }

    pub fn as_url(&self) -> &url::Url {
        &self.0
    }
}

pub fn build_wire(
    endpoint: &str,
    request: &XrpcRequest,
) -> Result<HttpWireInstruction, XrpcFailure> {
    let parsed = XrpcOrigin::parse_for(endpoint, request.operation().as_str())?;
    let origin = parsed.as_url().origin().ascii_serialization();
    let mut pairs = Vec::new();
    for (name, value) in request.query() {
        query_pairs(&mut pairs, name, value);
    }
    let mut target = format!("{}{}", origin, request.path());
    if !pairs.is_empty() {
        target.push('?');
        target.push_str(&pairs.join("&"));
    }
    let mut headers: Vec<_> = request
        .headers()
        .iter()
        .map(|(name, value)| RawHeaderField {
            name: name.clone(),
            value: value.clone(),
        })
        .collect();
    let body = match request.body() {
        XrpcBody::Absent => Vec::new(),
        XrpcBody::Encoded { media_type, bytes } => {
            headers.push(RawHeaderField {
                name: "Content-Type".to_owned(),
                value: media_type.as_bytes().to_vec(),
            });
            bytes.clone()
        }
    };
    Ok(HttpWireInstruction {
        method: match request.method() {
            XrpcMethod::Query => "GET",
            XrpcMethod::Procedure => "POST",
        }
        .to_owned(),
        target,
        headers,
        body,
    })
}

fn query_pairs(pairs: &mut Vec<String>, name: &str, value: &QueryValue) {
    let value = match value {
        QueryValue::Repeated(values) => {
            for value in values {
                query_pairs(pairs, name, value);
            }
            return;
        }
        QueryValue::String(value) => value.clone(),
        QueryValue::Integer(value) => value.to_string(),
        QueryValue::Boolean(value) => value.to_string(),
    };
    pairs.push(format!(
        "{}={}",
        percent_encode(name),
        percent_encode(&value)
    ));
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
