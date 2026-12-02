use crate::adapter::Context;
use crate::adapter::{
    self, AuthBasis, Body, Codec, CodecLookup, DeclaredError, DecodedValue, Operation, Origin,
    Subscription,
};
use crate::drisl::hex;
use necoherence::semantic_codegen_runtime::{self as rt, RuntimeFailure};
use necoherence::semantic_types::{PathStep, SlotValue, ValueCondition};
use necoherence::semantic_validation::ValidationFailure;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecFailure {
    NonCodec { type_id: String, kind: &'static str },
    UnknownType { type_id: String },
}

impl fmt::Display for CodecFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonCodec { type_id, kind } => write!(formatter, "non-codec {kind}: {type_id}"),
            Self::UnknownType { type_id } => write!(formatter, "unknown TypeId: {type_id}"),
        }
    }
}

impl std::error::Error for CodecFailure {}

pub fn value_codec(type_id: &str) -> Result<Codec, CodecFailure> {
    match adapter::codec(type_id) {
        CodecLookup::Codec(codec) => Ok(codec),
        CodecLookup::NonCodec(kind) => Err(CodecFailure::NonCodec {
            type_id: type_id.to_owned(),
            kind,
        }),
        CodecLookup::UnknownType => Err(CodecFailure::UnknownType {
            type_id: type_id.to_owned(),
        }),
    }
}

#[derive(Debug)]
pub struct WireFailure {
    pub operation_identity: String,
    pub phase: &'static str,
    pub condition: &'static str,
    pub field: String,
    pub observed: String,
    pub source_evidence: Vec<Origin>,
    pub codec_failure: Option<CodecFailure>,
    cause: Option<RuntimeFailure>,
}

impl WireFailure {
    pub(crate) fn local(
        identity: &str,
        phase: &'static str,
        condition: &'static str,
        observed: impl Into<String>,
    ) -> Self {
        Self {
            operation_identity: identity.to_owned(),
            phase,
            condition,
            field: String::new(),
            observed: observed.into(),
            source_evidence: Vec::new(),
            codec_failure: None,
            cause: None,
        }
    }

    pub(crate) fn runtime(
        identity: &str,
        phase: &'static str,
        type_id: &str,
        cause: RuntimeFailure,
    ) -> Self {
        let (field, condition, observed) = match &cause {
            RuntimeFailure::Validation(ValidationFailure::Value(failure)) => (
                pointer(&failure.value_path),
                match failure.condition {
                    ValueCondition::MissingRequired => "required",
                    ValueCondition::NullNotAllowed | ValueCondition::WrongValueKind(_) => "type",
                    _ => "schema_violation",
                },
                observed_slot(&failure.observed),
            ),
            _ => (String::new(), "codec_failure", cause.to_string()),
        };
        Self {
            operation_identity: identity.to_owned(),
            phase,
            condition,
            field,
            observed,
            source_evidence: adapter::origins_for(type_id),
            codec_failure: None,
            cause: Some(cause),
        }
    }

    fn codec(identity: &str, phase: &'static str, cause: CodecFailure) -> Self {
        let (type_id, condition) = match &cause {
            CodecFailure::NonCodec { type_id, .. } => (type_id, "non_codec"),
            CodecFailure::UnknownType { type_id } => (type_id, "unknown_type"),
        };
        let mut failure = Self::local(identity, phase, condition, cause.to_string());
        failure.source_evidence = adapter::origins_for(type_id);
        failure.codec_failure = Some(cause);
        failure
    }
}

impl fmt::Display for WireFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}: {}: {} at {}: {}",
            self.operation_identity, self.phase, self.condition, self.field, self.observed
        )
    }
}

impl std::error::Error for WireFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause
            .as_ref()
            .map(|cause| cause as &dyn std::error::Error)
            .or_else(|| {
                self.codec_failure
                    .as_ref()
                    .map(|cause| cause as &dyn std::error::Error)
            })
    }
}

fn observed_slot(value: &SlotValue) -> String {
    match value {
        SlotValue::Absent => "Absent".to_owned(),
        SlotValue::Null => "Null".to_owned(),
        SlotValue::Present(value) => match rt::encode_json(value) {
            Ok(value) => format!("Present({value})"),
            Err(cause) => format!("Present(encoding failure: {cause})"),
        },
    }
}

fn pointer(path: &[PathStep]) -> String {
    let mut result = String::new();
    for step in path {
        match step {
            PathStep::Field(name) => {
                result.push('/');
                result.push_str(&name.replace('~', "~0").replace('/', "~1"));
            }
            PathStep::Index(index) => {
                result.push('/');
                result.push_str(&index.to_string());
            }
            PathStep::Variant(_) => {}
        }
    }
    result
}

#[derive(Debug, Clone, Copy)]
pub enum OperationDescriptor<'a> {
    Operation(&'a Operation),
    Subscription(&'a Subscription),
}

impl<'a> OperationDescriptor<'a> {
    pub fn identity(self) -> &'a str {
        match self {
            Self::Operation(value) => &value.identity,
            Self::Subscription(value) => &value.identity,
        }
    }
    pub fn kind(self) -> &'a str {
        match self {
            Self::Operation(value) => &value.kind,
            Self::Subscription(_) => "subscription",
        }
    }
    pub fn method(self) -> &'a str {
        match self {
            Self::Operation(value) => &value.method,
            Self::Subscription(value) => &value.method,
        }
    }
    pub fn path(self) -> &'a str {
        match self {
            Self::Operation(value) => &value.path,
            Self::Subscription(value) => &value.path,
        }
    }
    pub fn params(self) -> &'a str {
        match self {
            Self::Operation(value) => &value.params,
            Self::Subscription(value) => &value.params,
        }
    }
    pub fn input(self) -> Option<&'a Body> {
        match self {
            Self::Operation(value) => Some(&value.input),
            Self::Subscription(_) => None,
        }
    }
    pub fn output(self) -> Option<&'a Body> {
        match self {
            Self::Operation(value) => Some(&value.output),
            Self::Subscription(_) => None,
        }
    }
    pub fn message(self) -> Option<&'a Body> {
        match self {
            Self::Operation(_) => None,
            Self::Subscription(value) => Some(&value.message),
        }
    }
    pub fn errors(self) -> &'a [DeclaredError] {
        match self {
            Self::Operation(value) => &value.declared_errors,
            Self::Subscription(value) => &value.declared_errors,
        }
    }
    pub fn source(self) -> &'a Origin {
        match self {
            Self::Operation(value) => &value.source,
            Self::Subscription(value) => &value.source,
        }
    }
    pub fn auth_basis(self) -> &'a AuthBasis {
        match self {
            Self::Operation(value) => &value.auth_basis,
            Self::Subscription(value) => &value.auth_basis,
        }
    }
}

pub fn operation_descriptor(identity: &str) -> Result<OperationDescriptor<'static>, WireFailure> {
    let library = crate::initialize_adapter().map_err(|cause| {
        WireFailure::local(
            identity,
            "operation",
            "adapter_initialization",
            cause.to_string(),
        )
    })?;
    library
        .operation(identity)
        .map(OperationDescriptor::Operation)
        .or_else(|| {
            library
                .subscription(identity)
                .map(OperationDescriptor::Subscription)
        })
        .ok_or_else(|| WireFailure::local(identity, "operation", "unknown_operation", identity))
}

fn descriptor(
    identity: &str,
    phase: &'static str,
    type_id: &str,
) -> Result<adapter::TypeDescriptor, WireFailure> {
    adapter::type_descriptor(type_id).ok_or_else(|| {
        WireFailure::codec(
            identity,
            phase,
            CodecFailure::UnknownType {
                type_id: type_id.to_owned(),
            },
        )
    })
}

fn codec(identity: &str, phase: &'static str, type_id: &str) -> Result<Codec, WireFailure> {
    value_codec(type_id).map_err(|cause| WireFailure::codec(identity, phase, cause))
}

#[derive(Debug, PartialEq)]
pub enum WireBody<'a, T = Value> {
    Empty,
    Json(T),
    Bytes(&'a [u8]),
}

#[derive(Debug, PartialEq)]
pub enum EncodedBody<'a> {
    Empty,
    Json(Vec<u8>),
    Bytes(&'a [u8]),
}

impl EncodedBody<'_> {
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Json(bytes) => bytes,
            Self::Bytes(bytes) => bytes,
        }
    }
    pub fn to_normalized_json(&self) -> Value {
        match self {
            Self::Empty => json!({"kind":"empty", "hex":""}),
            Self::Json(bytes) => json!({"kind":"json", "hex":hex(bytes)}),
            Self::Bytes(bytes) => json!({"kind":"bytes", "hex":hex(bytes)}),
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct WireRequest<'a> {
    pub method: &'static str,
    pub path: String,
    pub query: String,
    pub body_encoding: Option<&'static str>,
    pub content_type: Option<&'a str>,
    pub body: EncodedBody<'a>,
}

impl WireRequest<'_> {
    pub fn to_normalized_json(&self) -> Value {
        json!({"method":self.method, "path":self.path, "query":self.query, "body_encoding":self.body_encoding, "content_type":self.content_type, "body":self.body.to_normalized_json()})
    }
}

fn query_scalar(value: &Value) -> Option<Cow<'_, str>> {
    match value {
        Value::String(value) => Some(Cow::Borrowed(value)),
        Value::Bool(value) => Some(Cow::Borrowed(if *value { "true" } else { "false" })),
        Value::Number(value) if value.is_i64() || value.is_u64() => {
            Some(Cow::Owned(value.to_string()))
        }
        _ => None,
    }
}

pub fn encode_request<'a>(
    cx: &Context,
    identity: &str,
    params: Value,
    body: WireBody<'a>,
    content_type: Option<&'a str>,
) -> Result<WireRequest<'a>, WireFailure> {
    let operation = operation_descriptor(identity)?;
    let params_type = descriptor(identity, "parameters", operation.params())?;
    let params = if params_type.kind == "Unit" {
        match params {
            Value::Object(ref fields) if fields.is_empty() => params,
            _ => {
                return Err(WireFailure::local(
                    identity,
                    "parameters",
                    "unexpected_parameters",
                    params.to_string(),
                ))
            }
        }
    } else {
        let codec = codec(identity, "parameters", operation.params())?;
        let typed = codec
            .decode_with_defaults(cx, &params.to_string())
            .map_err(|cause| {
                WireFailure::runtime(identity, "parameters", operation.params(), cause)
            })?;
        let encoded = codec.encode(cx, typed).map_err(|cause| {
            WireFailure::runtime(identity, "parameters", operation.params(), cause)
        })?;
        serde_json::from_str(&encoded).map_err(|cause| {
            WireFailure::local(identity, "parameters", "json", cause.to_string())
        })?
    };
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if let Value::Object(fields) = &params {
        for (name, value) in fields {
            if !params_type.field_names.contains(&name.as_str()) {
                continue;
            }
            let values = match value {
                Value::Array(values) => values.as_slice(),
                value => std::slice::from_ref(value),
            };
            for value in values {
                let scalar = query_scalar(value).ok_or_else(|| {
                    WireFailure::local(identity, "parameters", "query_scalar", value.to_string())
                })?;
                query.append_pair(name, &scalar);
            }
        }
    }
    let input = operation.input();
    let encoding = input.and_then(|input| input.encoding.as_deref());
    let input_type = input
        .map(|input| descriptor(identity, "input", &input.type_id))
        .transpose()?;
    let (body, content_type) = match (input_type, body) {
        (None, WireBody::Empty) => (EncodedBody::Empty, None),
        (Some(kind), WireBody::Empty) if kind.kind == "Unit" => (EncodedBody::Empty, None),
        (Some(kind), WireBody::Bytes(bytes)) if kind.kind == "RawBody" => {
            let encoding = encoding.ok_or_else(|| {
                WireFailure::local(identity, "input", "body_encoding", "missing raw encoding")
            })?;
            let chosen = match content_type {
                Some(chosen)
                    if !encoding.contains('*')
                        || !chosen.split(';').next().unwrap_or("").contains('*') =>
                {
                    chosen
                }
                None if !encoding.contains('*') => encoding,
                _ => {
                    return Err(WireFailure::local(
                        identity,
                        "input",
                        "content-type-required",
                        encoding,
                    ))
                }
            };
            if !mime_matches(encoding, chosen) {
                return Err(WireFailure::local(
                    identity,
                    "input",
                    "content-type-mismatch",
                    chosen,
                ));
            }
            (EncodedBody::Bytes(bytes), Some(chosen))
        }
        (Some(kind), WireBody::Json(value))
            if kind.kind != "Unit"
                && kind.kind != "RawBody"
                && encoding == Some("application/json") =>
        {
            let codec = codec(identity, "input", kind.type_id)?;
            let typed = codec
                .decode(cx, &value.to_string())
                .map_err(|cause| WireFailure::runtime(identity, "input", kind.type_id, cause))?;
            let encoded = codec
                .encode(cx, typed)
                .map_err(|cause| WireFailure::runtime(identity, "input", kind.type_id, cause))?;
            let chosen = content_type.unwrap_or("application/json");
            if !mime_matches("application/json", chosen) {
                return Err(WireFailure::local(
                    identity,
                    "input",
                    "content-type-mismatch",
                    chosen,
                ));
            }
            (EncodedBody::Json(encoded.into_bytes()), Some(chosen))
        }
        (_, body) => {
            return Err(WireFailure::local(
                identity,
                "input",
                "body_encoding",
                format!("{body:?}"),
            ))
        }
    };
    Ok(WireRequest {
        method: operation.method(),
        path: operation.path().to_owned(),
        query: query.finish(),
        body_encoding: encoding,
        content_type,
        body,
    })
}

pub(crate) fn mime_matches(encoding: &str, content_type: &str) -> bool {
    let mime = content_type.split(';').next().unwrap_or("").trim();
    let Some((major, minor)) = mime.split_once('/') else {
        return false;
    };
    if major.is_empty()
        || minor.is_empty()
        || minor.contains('/')
        || major.contains('*')
        || minor.contains('*')
    {
        return false;
    }
    if encoding == "*/*" {
        return true;
    }
    if let Some(prefix) = encoding.strip_suffix("/*") {
        return major.eq_ignore_ascii_case(prefix);
    }
    encoding.eq_ignore_ascii_case(mime)
}

pub fn decode_output<'a>(
    cx: &Context,
    identity: &str,
    bytes: &'a [u8],
) -> Result<WireBody<'a, DecodedValue>, WireFailure> {
    let operation = operation_descriptor(identity)?;
    let output = operation
        .output()
        .ok_or_else(|| WireFailure::local(identity, "output", "subscription_output", identity))?;
    let kind = descriptor(identity, "output", &output.type_id)?;
    match kind.kind {
        "Unit" if bytes.is_empty() => Ok(WireBody::Empty),
        "Unit" => Err(WireFailure::local(
            identity,
            "output",
            "unexpected_body",
            hex(bytes),
        )),
        "RawBody" => Ok(WireBody::Bytes(bytes)),
        _ if output.encoding.as_deref() == Some("application/json") => {
            let text = std::str::from_utf8(bytes).map_err(|cause| {
                WireFailure::local(identity, "output", "utf8", cause.to_string())
            })?;
            let value = codec(identity, "output", &output.type_id)?
                .decode(cx, text)
                .map_err(|cause| {
                    WireFailure::runtime(identity, "output", &output.type_id, cause)
                })?;
            Ok(WireBody::Json(value))
        }
        _ => Err(WireFailure::local(
            identity,
            "output",
            "body_encoding",
            format!("{:?}", output.encoding),
        )),
    }
}

#[derive(Debug)]
pub enum ErrorResponse<'a> {
    Declared {
        operation_identity: &'a str,
        error: String,
        message: Option<String>,
    },
    Unknown {
        operation_identity: &'a str,
        error: String,
        message: Option<String>,
        status: u16,
        content_type: &'a str,
        raw_body: &'a [u8],
    },
    SchemaViolation {
        operation_identity: &'a str,
        field: String,
        condition: &'static str,
        status: u16,
        content_type: &'a str,
        raw_body: &'a [u8],
        failure: WireFailure,
    },
    NonJson {
        operation_identity: &'a str,
        status: u16,
        content_type: &'a str,
        raw_body: &'a [u8],
    },
}

impl ErrorResponse<'_> {
    pub fn to_normalized_json(&self) -> Value {
        match self {
            Self::Declared {
                operation_identity,
                error,
                message,
            } => {
                json!({"kind":"declared_error", "operation_identity":operation_identity, "error":error, "message":message})
            }
            Self::Unknown {
                operation_identity,
                error,
                message,
                status,
                raw_body,
                ..
            } => {
                json!({"kind":"unknown_error", "operation_identity":operation_identity, "error":error, "message":message, "status":status, "raw_body":hex(raw_body)})
            }
            Self::SchemaViolation {
                operation_identity,
                field,
                condition,
                status,
                raw_body,
                ..
            } => {
                json!({"kind":"schema_violation", "operation_identity":operation_identity, "field":field, "condition":condition, "status":status, "raw_body":hex(raw_body)})
            }
            Self::NonJson {
                operation_identity,
                status,
                raw_body,
                ..
            } => {
                json!({"kind":"non_json_failure", "operation_identity":operation_identity, "status":status, "raw_body":hex(raw_body)})
            }
        }
    }
}

pub fn decode_error<'a>(
    cx: &Context,
    identity: &'a str,
    status: u16,
    content_type: &'a str,
    raw_body: &'a [u8],
) -> Result<ErrorResponse<'a>, WireFailure> {
    let operation = operation_descriptor(identity)?;
    let value = match serde_json::from_slice::<Value>(raw_body) {
        Ok(value @ Value::Object(_)) => value,
        _ => {
            return Ok(ErrorResponse::NonJson {
                operation_identity: identity,
                status,
                content_type,
                raw_body,
            })
        }
    };
    let library = crate::initialize_adapter().map_err(|cause| {
        WireFailure::local(
            identity,
            "errors",
            "adapter_initialization",
            cause.to_string(),
        )
    })?;
    let type_id = operation
        .errors()
        .first()
        .map(|error| error.type_id.as_str())
        .or_else(|| {
            library
                .values
                .iter()
                .find(|value| value["identity"].as_str() == Some("neco.atproto.xrpc#errorBody"))
                .and_then(|value| value["type_id"].as_str())
        })
        .ok_or_else(|| {
            WireFailure::local(identity, "errors", "missing_error_contract", identity)
        })?;
    let codec = codec(identity, "errors", type_id)?;
    match codec.decode(cx, &value.to_string()) {
        Ok(_) => {}
        Err(cause @ RuntimeFailure::Validation(ValidationFailure::Value(_))) => {
            let failure = WireFailure::runtime(identity, "errors", type_id, cause);
            return Ok(ErrorResponse::SchemaViolation {
                operation_identity: identity,
                field: failure.field.clone(),
                condition: failure.condition,
                status,
                content_type,
                raw_body,
                failure,
            });
        }
        Err(cause) => return Err(WireFailure::runtime(identity, "errors", type_id, cause)),
    }
    let error = value.get("error").and_then(Value::as_str).ok_or_else(|| {
        WireFailure::local(identity, "errors", "error_contract", value.to_string())
    })?;
    let condition = if error.chars().any(char::is_whitespace) {
        Some("no_whitespace")
    } else if !error.is_ascii() {
        Some("ascii")
    } else {
        None
    };
    if let Some(condition) = condition {
        let mut failure = WireFailure::local(identity, "errors", condition, error);
        failure.field = "/error".to_owned();
        failure.source_evidence = adapter::origins_for(type_id);
        return Ok(ErrorResponse::SchemaViolation {
            operation_identity: identity,
            field: failure.field.clone(),
            condition,
            status,
            content_type,
            raw_body,
            failure,
        });
    }
    let error = error.to_owned();
    let message = value
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if operation
        .errors()
        .iter()
        .any(|declared| declared.name == error)
    {
        Ok(ErrorResponse::Declared {
            operation_identity: identity,
            error,
            message,
        })
    } else {
        Ok(ErrorResponse::Unknown {
            operation_identity: identity,
            error,
            message,
            status,
            content_type,
            raw_body,
        })
    }
}

#[derive(Debug)]
pub struct OperationValue {
    pub descriptor: OperationDescriptor<'static>,
    pub effect_class: &'static str,
    pub input_provenance: Vec<Origin>,
    pub input_schema_identity: Vec<String>,
    pub output_schema_identity: Option<String>,
    pub failure_phases: Vec<&'static str>,
}

fn schema_identity(identity: &str, stage: &str, kind: &str) -> String {
    format!(
        "{identity}#main/{stage}{}",
        if stage != "parameters" && !matches!(kind, "Unit" | "RawBody") {
            "/schema"
        } else {
            ""
        }
    )
}

impl OperationValue {
    pub fn to_normalized_json(&self) -> Value {
        let operation = self.descriptor;
        let provenance: Vec<Value> = self.input_provenance.iter().map(|origin| json!({
            "identity":operation.identity(), "repository":origin.source.repository, "revision":origin.source.revision,
            "path":origin.source.path, "schema_pointer":origin.locator.first(),
        })).collect();
        json!({"operation_identity":operation.identity(), "source_revision":operation.source().source.revision,
            "kind":operation.kind(), "method":operation.method(), "path":operation.path(), "effect_class":self.effect_class,
            "input_provenance":provenance, "input_schema_identity":self.input_schema_identity,
            "output_schema_identity":self.output_schema_identity, "failure_phases":self.failure_phases,
            "auth":operation.auth_basis().status, "params_type_id":operation.params(),
            "input_type_id":operation.input().map(|body| &body.type_id), "output_type_id":operation.output().map(|body| &body.type_id),
            "message_type_id":operation.message().map(|body| &body.type_id)})
    }
}

pub fn operation_value(identity: &str) -> Result<OperationValue, WireFailure> {
    let operation = operation_descriptor(identity)?;
    let mut input_provenance = Vec::new();
    let mut input_schema_identity = Vec::new();
    let mut failure_phases = Vec::new();
    for (stage, type_id) in [
        ("parameters", Some(operation.params())),
        ("input", operation.input().map(|body| body.type_id.as_str())),
    ] {
        if let Some(type_id) = type_id {
            let kind = descriptor(identity, stage, type_id)?;
            if kind.kind != "Unit" {
                input_provenance.extend(adapter::origins_for(type_id));
                input_schema_identity.push(schema_identity(identity, stage, kind.kind));
                failure_phases.push(stage);
            }
        }
    }
    let (stage, body) = if operation.kind() == "subscription" {
        ("message", operation.message())
    } else {
        ("output", operation.output())
    };
    let output_schema_identity = match body {
        Some(body) => {
            let kind = descriptor(identity, stage, &body.type_id)?;
            if kind.kind == "Unit" {
                None
            } else {
                failure_phases.push(stage);
                Some(schema_identity(identity, stage, kind.kind))
            }
        }
        None => None,
    };
    if !operation.errors().is_empty() {
        failure_phases.push("errors");
    }
    let effect_class = match operation.kind() {
        "query"
            if operation.output().and_then(|body| body.encoding.as_deref())
                == Some("application/json") =>
        {
            "Q-JSON"
        }
        "query" => "Q-BINARY",
        "procedure"
            if operation
                .input()
                .and_then(|body| body.encoding.as_deref())
                .is_some_and(|encoding| encoding != "application/json") =>
        {
            "P-BINARY"
        }
        "procedure" => "P-JSON",
        "subscription" => "S-FRAME",
        other => {
            return Err(WireFailure::local(
                identity,
                "operation",
                "operation_kind",
                other,
            ))
        }
    };
    Ok(OperationValue {
        descriptor: operation,
        effect_class,
        input_provenance,
        input_schema_identity,
        output_schema_identity,
        failure_phases,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observed_slot_preserves_presence_and_exact_numbers() {
        assert_eq!(observed_slot(&SlotValue::Absent), "Absent");
        assert_eq!(observed_slot(&SlotValue::Null), "Null");
        for spelling in [
            "900719925474099312345678901234567890",
            "-900719925474099312345678901234567890",
            "1.25",
            "0.000000000125e-190",
        ] {
            let value = rt::decode_json(spelling).unwrap();
            assert_eq!(
                observed_slot(&SlotValue::Present(value)),
                format!("Present({spelling})")
            );
        }
    }

    #[test]
    fn wire_materializes_defaults_and_preserves_repeated_query_values() {
        let cx = crate::initialize_lexicon().unwrap();
        let request = encode_request(
            cx,
            "app.bsky.feed.getTimeline",
            json!({}),
            WireBody::Empty,
            None,
        )
        .unwrap();
        assert_eq!(
            (request.method, request.path.as_str()),
            ("GET", "/xrpc/app.bsky.feed.getTimeline")
        );
        assert!(url::form_urlencoded::parse(request.query.as_bytes())
            .any(|(name, value)| name == "limit" && value == "50"));
        let supplied = [
            "at://alice.test/app.bsky.graph.starterpack/one",
            "at://alice.test/app.bsky.graph.starterpack/two",
        ];
        let request = encode_request(
            cx,
            "app.bsky.graph.getStarterPacks",
            json!({"uris":supplied}),
            WireBody::Empty,
            None,
        )
        .unwrap();
        let uris: Vec<_> = url::form_urlencoded::parse(request.query.as_bytes())
            .filter(|(name, _)| name == "uris")
            .map(|(_, value)| value.into_owned())
            .collect();
        assert_eq!(uris, supplied);
        let request = encode_request(
            cx,
            "com.atproto.sync.subscribeRepos",
            json!({"cursor":7}),
            WireBody::Empty,
            None,
        )
        .unwrap();
        assert_eq!(
            (request.method, request.query.as_str()),
            ("GET", "cursor=7")
        );
        assert!(encode_request(
            cx,
            "app.bsky.feed.getTimeline",
            json!({"limit":101}),
            WireBody::Empty,
            None
        )
        .is_err());
        for unknown in [
            json!(true),
            Value::Null,
            json!({"nested":[]}),
            json!([null]),
        ] {
            let request = encode_request(
                cx,
                "app.bsky.feed.getTimeline",
                json!({"future":unknown,"cursor":"next"}),
                WireBody::Empty,
                None,
            )
            .unwrap();
            assert_eq!(
                url::form_urlencoded::parse(request.query.as_bytes())
                    .collect::<std::collections::BTreeMap<_, _>>(),
                [
                    ("limit".into(), "50".into()),
                    ("cursor".into(), "next".into())
                ]
                .into()
            );
        }
    }

    #[test]
    fn wire_serializes_json_and_keeps_opaque_bytes() {
        let cx = crate::initialize_lexicon().unwrap();
        let body = json!({"identifier":"alice.test", "password":"secret"});
        let request = encode_request(
            cx,
            "com.atproto.server.createSession",
            json!({}),
            WireBody::Json(body.clone()),
            None,
        )
        .unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.content_type, Some("application/json"));
        assert_eq!(
            serde_json::from_slice::<Value>(request.body.bytes()).unwrap(),
            body
        );
        let bytes = [0, 1, 0xff, 0x80];
        let request = encode_request(
            cx,
            "com.atproto.repo.uploadBlob",
            json!({}),
            WireBody::Bytes(&bytes),
            Some("image/png"),
        )
        .unwrap();
        assert_eq!(request.body.bytes(), bytes);
        assert_eq!(request.content_type, Some("image/png"));
        for content_type in [None, Some("*/*")] {
            let failure = encode_request(
                cx,
                "com.atproto.repo.uploadBlob",
                json!({}),
                WireBody::Bytes(&bytes),
                content_type,
            )
            .unwrap_err();
            assert_eq!(failure.condition, "content-type-required");
        }
        let failure = encode_request(
            cx,
            "com.atproto.server.createSession",
            json!({}),
            WireBody::Json(body),
            Some("text/plain"),
        )
        .unwrap_err();
        assert_eq!(failure.condition, "content-type-mismatch");
        match decode_output(cx, "com.atproto.sync.getRepo", &bytes).unwrap() {
            WireBody::Bytes(actual) => assert_eq!(actual, bytes),
            body => panic!("expected opaque output, got {body:?}"),
        }
        match decode_output(
            cx,
            "com.atproto.identity.resolveHandle",
            br#"{"did":"did:plc:abcdefghijklmnopqrstuvwx"}"#,
        )
        .unwrap()
        {
            WireBody::Json(value) => {
                let codec = value_codec(value.type_id()).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&codec.encode(cx, value).unwrap()).unwrap(),
                    json!({"did":"did:plc:abcdefghijklmnopqrstuvwx"})
                );
            }
            body => panic!("expected typed JSON output, got {body:?}"),
        }
        assert!(decode_output(cx, "com.atproto.identity.resolveHandle", br#"{"did":7}"#).is_err());
        let raw = br#"{"preferences":[],"did":"did:plc:abcdefghijklmnopqrstuvwx"}"#;
        let value = match decode_output(cx, "app.bsky.actor.getPreferences", raw).unwrap() {
            WireBody::Json(value) => value,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            value.type_id(),
            operation_descriptor("app.bsky.actor.getPreferences")
                .unwrap()
                .output()
                .unwrap()
                .type_id
        );
        let failure = decode_output(cx, "com.atproto.server.getSession", raw).unwrap_err();
        assert_eq!(
            (failure.phase, failure.field.as_str(), failure.condition),
            ("output", "/handle", "required")
        );
        assert!(!failure.source_evidence.is_empty());
        assert!(failure
            .source_evidence
            .iter()
            .all(|origin| !origin.source.repository.is_empty()
                && !origin.source.revision.is_empty()
                && !origin.source.path.is_empty()
                && !origin.locator.is_empty()));
    }

    #[test]
    fn wire_distinguishes_errors_and_preserves_http_failure_evidence() {
        let cx = crate::initialize_lexicon().unwrap();
        let identity = "com.atproto.repo.getRecord";
        for content_type in ["application/json", "text/plain"] {
            let declared = decode_error(
                cx,
                identity,
                400,
                content_type,
                br#"{"error":"RecordNotFound","message":"missing"}"#,
            )
            .unwrap();
            assert_eq!(
                declared.to_normalized_json(),
                json!({"kind":"declared_error", "operation_identity":identity, "error":"RecordNotFound", "message":"missing"})
            );
        }
        let bytes = br#"{"error":"FutureError"}"#;
        let unknown =
            decode_error(cx, identity, 503, "application/json; charset=utf-8", bytes).unwrap();
        assert_eq!(
            unknown.to_normalized_json(),
            json!({"kind":"unknown_error", "operation_identity":identity, "error":"FutureError", "message":null, "status":503, "raw_body":hex(bytes)})
        );
        for (bytes, field, condition) in [
            (&b"{}"[..], "/error", "required"),
            (&b"{\"error\":7}"[..], "/error", "type"),
            (
                &b"{\"error\":\"Bad\",\"message\":null}"[..],
                "/message",
                "type",
            ),
            (&b"{\"error\":\"Bad Name\"}"[..], "/error", "no_whitespace"),
            (
                &b"{\"error\":\"Bad\\tName\"}"[..],
                "/error",
                "no_whitespace",
            ),
            ("{\"error\":\"Érror\"}".as_bytes(), "/error", "ascii"),
        ] {
            let response = decode_error(cx, identity, 400, "application/json", bytes).unwrap();
            assert_eq!(
                response.to_normalized_json(),
                json!({"kind":"schema_violation", "operation_identity":identity, "field":field, "condition":condition, "status":400, "raw_body":hex(bytes)})
            );
        }
        for bytes in [
            &b"[]"[..],
            &b"{\"error\":"[..],
            &[0xff][..],
            &b"<html>failure</html>"[..],
        ] {
            let response = decode_error(cx, identity, 502, "text/html", bytes).unwrap();
            assert_eq!(
                response.to_normalized_json(),
                json!({"kind":"non_json_failure", "operation_identity":identity, "status":502, "raw_body":hex(bytes)})
            );
        }
        assert!(matches!(
            decode_error(
                cx,
                "app.bsky.actor.getPreferences",
                400,
                "text/plain",
                br#"{"error":"Unknown"}"#
            )
            .unwrap(),
            ErrorResponse::Unknown { .. }
        ));
    }

    #[test]
    fn wire_operation_values_derive_schema_and_effect_from_adapter_declarations() {
        let library = crate::initialize_adapter().unwrap();
        assert_eq!(library.operations.len() + library.subscriptions.len(), 64);
        for (identity, status) in [
            ("app.bsky.feed.getTimeline", "required"),
            ("app.bsky.actor.getProfile", "optional"),
            ("com.atproto.identity.resolveHandle", "none"),
            ("com.atproto.sync.subscribeRepos", "none"),
        ] {
            let basis = operation_value(identity).unwrap().descriptor.auth_basis();
            assert_eq!(
                (basis.status.as_str(), basis.owner.as_str()),
                (status, "SDK route policy")
            );
        }
        assert_eq!(library.external.conditions.len(), 12);
        assert!(library.external.bindings.is_empty());
        assert!(library
            .operations
            .iter()
            .all(|operation| operation.external_outcomes.is_empty()));
        for identity in library
            .operations
            .iter()
            .map(|operation| operation.identity.as_str())
            .chain(
                library
                    .subscriptions
                    .iter()
                    .map(|operation| operation.identity.as_str()),
            )
        {
            let value = operation_value(identity).unwrap();
            assert!(matches!(
                value.descriptor.auth_basis().status.as_str(),
                "required" | "optional" | "none"
            ));
            assert!(!value.descriptor.source().source.repository.is_empty());
            assert!(adapter::type_descriptor(value.descriptor.params()).is_some());
        }
        let value = operation_value("com.atproto.sync.subscribeRepos").unwrap();
        assert_eq!(value.effect_class, "S-FRAME");
        assert_eq!(
            value.output_schema_identity.as_deref(),
            Some("com.atproto.sync.subscribeRepos#main/message/schema")
        );
        assert_eq!(value.failure_phases, ["parameters", "message", "errors"]);
        let binary = operation_value("com.atproto.repo.uploadBlob").unwrap();
        assert_eq!(binary.effect_class, "P-BINARY");
        assert_eq!(
            binary.input_schema_identity,
            ["com.atproto.repo.uploadBlob#main/input"]
        );
        assert_eq!(binary.input_provenance[0].locator, ["/defs/main/input"]);
        assert!(operation_value("unknown.operation").is_err());
        assert!(matches!(
            value_codec("unknown TypeId"),
            Err(CodecFailure::UnknownType { .. })
        ));
    }
}
