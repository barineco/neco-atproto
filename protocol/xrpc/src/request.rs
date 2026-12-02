use crate::error::{XrpcFailure, XrpcFailureKind};
use neco_atproto_core::Nsid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XrpcMethod {
    Query,
    Procedure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryValue {
    String(String),
    Integer(i64),
    Boolean(bool),
    Repeated(Vec<QueryValue>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XrpcBody {
    Absent,
    Encoded { media_type: String, bytes: Vec<u8> },
}

#[derive(Clone, PartialEq, Eq)]
pub struct XrpcRequest {
    operation: Nsid,
    method: XrpcMethod,
    query: Vec<(String, QueryValue)>,
    body: XrpcBody,
    headers: Vec<(String, Vec<u8>)>,
}

impl XrpcRequest {
    pub fn new(
        operation: Nsid,
        method: XrpcMethod,
        query: Vec<(String, QueryValue)>,
        body: XrpcBody,
        headers: Vec<(String, Vec<u8>)>,
    ) -> Result<Self, XrpcFailure> {
        let fail = |condition| {
            XrpcFailure::new(
                XrpcFailureKind::Input,
                operation.as_str(),
                "supplied request",
                condition,
            )
        };
        if method == XrpcMethod::Query && body != XrpcBody::Absent {
            let length = match &body {
                XrpcBody::Absent => 0,
                XrpcBody::Encoded { bytes, .. } => bytes.len(),
            };
            return Err(fail("query body must be absent")
                .at("body")
                .with_witness(format!("body length={length}")));
        }
        if query
            .iter()
            .any(|(name, value)| name.is_empty() || !query_value_valid(value))
        {
            return Err(fail("invalid query value").at("query"));
        }
        if headers.iter().any(|(name, value)| {
            !token(name)
                || value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0))
                || name.eq_ignore_ascii_case("content-type")
        }) {
            return Err(fail("invalid header or body-owned Content-Type").at("headers"));
        }
        if let XrpcBody::Encoded { media_type, .. } = &body {
            if !media_type_valid(media_type) {
                return Err(fail("invalid body media type").at("body.media_type"));
            }
        }
        Ok(Self {
            operation,
            method,
            query,
            body,
            headers,
        })
    }
    pub fn operation(&self) -> &Nsid {
        &self.operation
    }
    pub fn method(&self) -> XrpcMethod {
        self.method
    }
    pub fn query(&self) -> &[(String, QueryValue)] {
        &self.query
    }
    pub fn body(&self) -> &XrpcBody {
        &self.body
    }
    pub fn headers(&self) -> &[(String, Vec<u8>)] {
        &self.headers
    }
    pub fn path(&self) -> String {
        format!("/xrpc/{}", self.operation.as_str())
    }
}

impl std::fmt::Debug for XrpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XrpcRequest")
            .field("operation", &self.operation)
            .field("method", &self.method)
            .field(
                "header_names",
                &self.headers.iter().map(|h| &h.0).collect::<Vec<_>>(),
            )
            .finish()
    }
}

fn query_value_valid(value: &QueryValue) -> bool {
    match value {
        QueryValue::Repeated(values) => {
            values.iter().all(|v| !matches!(v, QueryValue::Repeated(_)))
        }
        _ => true,
    }
}

pub(crate) fn token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub(crate) fn media_type_valid(value: &str) -> bool {
    value.parse::<mime::Mime>().is_ok()
}
