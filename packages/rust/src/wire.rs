use crate::adapter::Context;
use crate::adapter::{
    self, AuthBasis, Body, Codec, CodecLookup, DeclaredError, DecodedValue, Operation, Origin,
    Subscription,
};
use crate::drisl::hex;
use necoherence::semantic_codegen_runtime::{self as rt, RuntimeFailure};
use necoherence::semantic_types::{PathStep, SlotValue, ValueCondition};
use necoherence::semantic_validation::ValidationFailure;
use serde_json::Value;
use std::borrow::Cow;
use std::fmt;

pub(crate) fn json_field<'a>(value: &'a rt::JsonValue, key: &str) -> Option<&'a rt::JsonValue> {
    match value {
        rt::JsonValue::Obj(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

pub(crate) fn json_str(value: &rt::JsonValue) -> Option<&str> {
    match value {
        rt::JsonValue::Str(text) => Some(text.as_str()),
        _ => None,
    }
}

fn opt_json_str(value: Option<&str>) -> rt::JsonValue {
    match value {
        Some(text) => rt::JsonValue::Str(text.to_owned()),
        None => rt::JsonValue::Null,
    }
}

#[derive(Debug, Clone)]
pub enum CodecFailure {
    NonCodec {
        type_id: String,
        kind: &'static str,
    },
    UnknownType {
        type_id: String,
    },
    Load {
        type_id: String,
        source: adapter::AdapterLoadFailure,
    },
}

impl fmt::Display for CodecFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonCodec { type_id, kind } => write!(formatter, "non-codec {kind}: {type_id}"),
            Self::UnknownType { type_id } => write!(formatter, "unknown TypeId: {type_id}"),
            Self::Load { type_id, source } => {
                write!(formatter, "adapter load failed for {type_id}: {source}")
            }
        }
    }
}

impl std::error::Error for CodecFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Load { source, .. } => Some(source),
            Self::NonCodec { .. } | Self::UnknownType { .. } => None,
        }
    }
}

pub fn value_codec(type_id: &str) -> Result<Codec, CodecFailure> {
    match adapter::codec(type_id).map_err(|source| CodecFailure::Load {
        type_id: type_id.to_owned(),
        source,
    })? {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseKind {
    ContentType,
    Utf8,
    Syntax,
    Schema,
}

impl ResponseKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ContentType => "content_type",
            Self::Utf8 => "utf8",
            Self::Syntax => "syntax",
            Self::Schema => "schema",
        }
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
    response_kind: Option<ResponseKind>,
    cause: Option<adapter::AdapterRuntimeFailure>,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl WireFailure {
    pub fn response_kind(&self) -> Option<ResponseKind> {
        self.response_kind
    }

    pub(crate) fn with_response_kind(mut self, kind: ResponseKind) -> Self {
        self.response_kind = Some(kind);
        self
    }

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
            response_kind: None,
            cause: None,
            source: None,
        }
    }

    pub(crate) fn with_source(
        mut self,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    pub(crate) fn runtime(
        identity: &str,
        phase: &'static str,
        type_id: &str,
        cause: adapter::AdapterRuntimeFailure,
    ) -> Self {
        let (field, condition, observed) = match &cause {
            adapter::AdapterRuntimeFailure::Runtime(RuntimeFailure::Validation(
                ValidationFailure::Value(failure),
            )) => (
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
        let (source_evidence, source) = match adapter::origins_for(type_id) {
            Ok(origins) => (origins, None),
            Err(load_err) => (
                Vec::new(),
                Some(Box::new(load_err) as Box<dyn std::error::Error + Send + Sync + 'static>),
            ),
        };
        Self {
            operation_identity: identity.to_owned(),
            phase,
            condition,
            field,
            observed,
            source_evidence,
            codec_failure: None,
            response_kind: None,
            cause: Some(cause),
            source,
        }
    }

    pub(crate) fn codec(identity: &str, phase: &'static str, cause: CodecFailure) -> Self {
        let (type_id, condition) = match &cause {
            CodecFailure::NonCodec { type_id, .. } => (type_id.as_str(), "non_codec"),
            CodecFailure::UnknownType { type_id } => (type_id.as_str(), "unknown_type"),
            CodecFailure::Load { type_id, .. } => (type_id.as_str(), "adapter_load"),
        };
        let mut failure = Self::local(identity, phase, condition, cause.to_string());
        match adapter::origins_for(type_id) {
            Ok(origins) => failure.source_evidence = origins,
            Err(load_err) => failure.source = Some(Box::new(load_err)),
        }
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
            .or_else(|| {
                self.source
                    .as_deref()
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
        .with_source(cause)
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
    adapter::type_descriptor(type_id)
        .map_err(|cause| {
            WireFailure::local(identity, phase, "adapter_load", cause.to_string())
                .with_source(cause)
        })?
        .ok_or_else(|| {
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
pub enum WireBody<'a, T = rt::JsonValue> {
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
    pub fn to_normalized_json(&self) -> rt::JsonValue {
        let (kind, hex_val) = match self {
            Self::Empty => ("empty", String::new()),
            Self::Json(bytes) => ("json", hex(bytes)),
            Self::Bytes(bytes) => ("bytes", hex(bytes)),
        };
        rt::JsonValue::Obj(vec![
            ("kind".to_owned(), rt::JsonValue::Str(kind.to_owned())),
            ("hex".to_owned(), rt::JsonValue::Str(hex_val)),
        ])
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
    pub fn to_normalized_json(&self) -> rt::JsonValue {
        rt::JsonValue::Obj(vec![
            (
                "method".to_owned(),
                rt::JsonValue::Str(self.method.to_owned()),
            ),
            ("path".to_owned(), rt::JsonValue::Str(self.path.clone())),
            ("query".to_owned(), rt::JsonValue::Str(self.query.clone())),
            ("body_encoding".to_owned(), opt_json_str(self.body_encoding)),
            ("content_type".to_owned(), opt_json_str(self.content_type)),
            ("body".to_owned(), self.body.to_normalized_json()),
        ])
    }
}

fn query_scalar(value: &rt::JsonValue) -> Option<Cow<'_, str>> {
    match value {
        rt::JsonValue::Str(value) => Some(Cow::Borrowed(value)),
        rt::JsonValue::Bool(value) => Some(Cow::Borrowed(if *value { "true" } else { "false" })),
        rt::JsonValue::Int(value) => {
            let text = value.to_string();
            if text.parse::<i64>().is_ok() || text.parse::<u64>().is_ok() {
                Some(Cow::Owned(text))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn encode_request<'a>(
    cx: &Context,
    identity: &str,
    params: rt::JsonValue,
    body: WireBody<'a>,
    content_type: Option<&'a str>,
) -> Result<WireRequest<'a>, WireFailure> {
    let operation = operation_descriptor(identity)?;
    let params_type = descriptor(identity, "parameters", operation.params())?;
    let params = if params_type.kind == "Unit" {
        match params {
            rt::JsonValue::Obj(ref fields) if fields.is_empty() => params,
            _ => {
                return Err(WireFailure::local(
                    identity,
                    "parameters",
                    "unexpected_parameters",
                    rt::encode_json(&params).unwrap_or_else(|err| err.to_string()),
                ))
            }
        }
    } else {
        let params_text = rt::encode_json(&params).map_err(|cause| {
            WireFailure::local(identity, "parameters", "json", cause.to_string()).with_source(cause)
        })?;
        let codec = codec(identity, "parameters", operation.params())?;
        let typed = codec
            .decode_with_defaults(cx, &params_text)
            .map_err(|cause| {
                WireFailure::runtime(identity, "parameters", operation.params(), cause)
            })?;
        let encoded = codec.encode(cx, typed).map_err(|cause| {
            WireFailure::runtime(identity, "parameters", operation.params(), cause)
        })?;
        necoherence::exact_json::parse_json_text(&encoded).map_err(|cause| {
            WireFailure::local(identity, "parameters", "json", cause.to_string()).with_source(cause)
        })?
    };
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if let rt::JsonValue::Obj(fields) = &params {
        for (name, value) in fields {
            if !params_type.field_names.contains(&name.as_str()) {
                continue;
            }
            let values = match value {
                rt::JsonValue::Arr(values) => values.as_slice(),
                value => std::slice::from_ref(value),
            };
            for value in values {
                let scalar = query_scalar(value).ok_or_else(|| {
                    WireFailure::local(
                        identity,
                        "parameters",
                        "query_scalar",
                        rt::encode_json(value).unwrap_or_else(|err| err.to_string()),
                    )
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
            let value_text = rt::encode_json(&value).map_err(|cause| {
                WireFailure::local(identity, "input", "json", cause.to_string()).with_source(cause)
            })?;
            let codec = codec(identity, "input", kind.type_id)?;
            let typed = codec
                .decode(cx, &value_text)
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

fn json_content_type_matches(content_type: &str) -> bool {
    let mut parts = content_type.split(';');
    let Some(mime) = parts.next().map(str::trim) else {
        return false;
    };
    if !mime.eq_ignore_ascii_case("application/json") {
        return false;
    }
    for param in parts {
        let trimmed = param.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name, value)) = trimmed.split_once('=') {
            if name.trim().eq_ignore_ascii_case("charset") {
                let value = value.trim();
                let unquoted = value
                    .strip_prefix('"')
                    .and_then(|inner| inner.strip_suffix('"'))
                    .unwrap_or(value);
                if !unquoted.eq_ignore_ascii_case("utf-8") {
                    return false;
                }
            }
        } else if trimmed.eq_ignore_ascii_case("charset") {
            return false;
        }
    }
    true
}

pub fn decode_output<'a>(
    cx: &Context,
    identity: &str,
    content_type: Option<&str>,
    bytes: &'a [u8],
) -> Result<WireBody<'a, DecodedValue>, WireFailure> {
    decode_output_with_type(cx, identity, None, content_type, bytes)
}

pub(crate) fn decode_output_with_type<'a>(
    cx: &Context,
    identity: &str,
    output_type_id: Option<&str>,
    content_type: Option<&str>,
    bytes: &'a [u8],
) -> Result<WireBody<'a, DecodedValue>, WireFailure> {
    let operation = operation_descriptor(identity)?;
    let output = operation
        .output()
        .ok_or_else(|| WireFailure::local(identity, "output", "subscription_output", identity))?;
    let target_type_id = output_type_id.unwrap_or(&output.type_id);
    let kind = descriptor(identity, "output", target_type_id)?;
    match kind.kind {
        "Unit" if bytes.is_empty() => Ok(WireBody::Empty),
        "Unit" => Err(
            WireFailure::local(identity, "output", "unexpected_body", hex(bytes))
                .with_response_kind(ResponseKind::Schema),
        ),
        "RawBody" => {
            let expected = output.encoding.as_deref().unwrap_or("");
            let actual = content_type.unwrap_or("");
            if !mime_matches(expected, actual) {
                return Err(
                    WireFailure::local(identity, "output", "content_type", actual)
                        .with_response_kind(ResponseKind::ContentType),
                );
            }
            Ok(WireBody::Bytes(bytes))
        }
        _ if output.encoding.as_deref() == Some("application/json") => {
            if !content_type.is_some_and(json_content_type_matches) {
                return Err(WireFailure::local(
                    identity,
                    "output",
                    "content_type",
                    content_type.unwrap_or(""),
                )
                .with_response_kind(ResponseKind::ContentType));
            }
            let text = std::str::from_utf8(bytes).map_err(|cause| {
                WireFailure::local(identity, "output", "utf8", cause.to_string())
                    .with_source(cause)
                    .with_response_kind(ResponseKind::Utf8)
            })?;
            let value = necoherence::exact_json::parse_json_text(text).map_err(|cause| {
                WireFailure::local(identity, "output", "syntax", cause.to_string())
                    .with_source(cause)
                    .with_response_kind(ResponseKind::Syntax)
            })?;
            let decoded = codec(identity, "output", target_type_id)
                .map_err(|err| err.with_response_kind(ResponseKind::Schema))?
                .decode_value(cx, value)
                .map_err(|cause| {
                    WireFailure::runtime(identity, "output", target_type_id, cause)
                        .with_response_kind(ResponseKind::Schema)
                })?;
            Ok(WireBody::Json(decoded))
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
    pub fn to_normalized_json(&self) -> rt::JsonValue {
        match self {
            Self::Declared {
                operation_identity,
                error,
                message,
            } => rt::JsonValue::Obj(vec![
                (
                    "kind".to_owned(),
                    rt::JsonValue::Str("declared_error".to_owned()),
                ),
                (
                    "operation_identity".to_owned(),
                    rt::JsonValue::Str((*operation_identity).to_owned()),
                ),
                ("error".to_owned(), rt::JsonValue::Str(error.clone())),
                ("message".to_owned(), opt_json_str(message.as_deref())),
            ]),
            Self::Unknown {
                operation_identity,
                error,
                message,
                status,
                raw_body,
                ..
            } => rt::JsonValue::Obj(vec![
                (
                    "kind".to_owned(),
                    rt::JsonValue::Str("unknown_error".to_owned()),
                ),
                (
                    "operation_identity".to_owned(),
                    rt::JsonValue::Str((*operation_identity).to_owned()),
                ),
                ("error".to_owned(), rt::JsonValue::Str(error.clone())),
                ("message".to_owned(), opt_json_str(message.as_deref())),
                (
                    "status".to_owned(),
                    rt::JsonValue::Int(rt::Integer::from(*status as u64)),
                ),
                ("raw_body".to_owned(), rt::JsonValue::Str(hex(raw_body))),
            ]),
            Self::SchemaViolation {
                operation_identity,
                field,
                condition,
                status,
                raw_body,
                ..
            } => rt::JsonValue::Obj(vec![
                (
                    "kind".to_owned(),
                    rt::JsonValue::Str("schema_violation".to_owned()),
                ),
                (
                    "operation_identity".to_owned(),
                    rt::JsonValue::Str((*operation_identity).to_owned()),
                ),
                ("field".to_owned(), rt::JsonValue::Str(field.clone())),
                (
                    "condition".to_owned(),
                    rt::JsonValue::Str((*condition).to_owned()),
                ),
                (
                    "status".to_owned(),
                    rt::JsonValue::Int(rt::Integer::from(*status as u64)),
                ),
                ("raw_body".to_owned(), rt::JsonValue::Str(hex(raw_body))),
            ]),
            Self::NonJson {
                operation_identity,
                status,
                raw_body,
                ..
            } => rt::JsonValue::Obj(vec![
                (
                    "kind".to_owned(),
                    rt::JsonValue::Str("non_json_failure".to_owned()),
                ),
                (
                    "operation_identity".to_owned(),
                    rt::JsonValue::Str((*operation_identity).to_owned()),
                ),
                (
                    "status".to_owned(),
                    rt::JsonValue::Int(rt::Integer::from(*status as u64)),
                ),
                ("raw_body".to_owned(), rt::JsonValue::Str(hex(raw_body))),
            ]),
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
        .with_source(cause)
    })?;
    let type_id = operation
        .errors()
        .first()
        .map(|error| error.type_id.as_str())
        .or_else(|| {
            library
                .values
                .iter()
                .find(|value| {
                    json_field(value, "identity").and_then(json_str)
                        == Some("neco.atproto.xrpc#errorBody")
                })
                .and_then(|value| json_field(value, "type_id").and_then(json_str))
        })
        .ok_or_else(|| {
            WireFailure::local(identity, "errors", "missing_error_contract", identity)
        })?;
    let codec = codec(identity, "errors", type_id)?;
    match codec.decode(cx, &value.to_string()) {
        Ok(_) => {}
        Err(
            cause @ adapter::AdapterRuntimeFailure::Runtime(RuntimeFailure::Validation(
                ValidationFailure::Value(_),
            )),
        ) => {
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
        failure.source_evidence = adapter::origins_for(type_id).map_err(|cause| {
            WireFailure::local(identity, "errors", "adapter_load", cause.to_string())
                .with_source(cause)
        })?;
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
    pub fn to_normalized_json(&self) -> rt::JsonValue {
        let operation = self.descriptor;
        let provenance: Vec<rt::JsonValue> = self
            .input_provenance
            .iter()
            .map(|origin| {
                rt::JsonValue::Obj(vec![
                    (
                        "identity".to_owned(),
                        rt::JsonValue::Str(operation.identity().to_owned()),
                    ),
                    (
                        "repository".to_owned(),
                        rt::JsonValue::Str(origin.source.repository.clone()),
                    ),
                    (
                        "revision".to_owned(),
                        rt::JsonValue::Str(origin.source.revision.clone()),
                    ),
                    (
                        "path".to_owned(),
                        rt::JsonValue::Str(origin.source.path.clone()),
                    ),
                    (
                        "schema_pointer".to_owned(),
                        opt_json_str(origin.locator.first().map(String::as_str)),
                    ),
                ])
            })
            .collect();
        rt::JsonValue::Obj(vec![
            (
                "operation_identity".to_owned(),
                rt::JsonValue::Str(operation.identity().to_owned()),
            ),
            (
                "source_revision".to_owned(),
                rt::JsonValue::Str(operation.source().source.revision.clone()),
            ),
            (
                "kind".to_owned(),
                rt::JsonValue::Str(operation.kind().to_owned()),
            ),
            (
                "method".to_owned(),
                rt::JsonValue::Str(operation.method().to_owned()),
            ),
            (
                "path".to_owned(),
                rt::JsonValue::Str(operation.path().to_owned()),
            ),
            (
                "effect_class".to_owned(),
                rt::JsonValue::Str(self.effect_class.to_owned()),
            ),
            (
                "input_provenance".to_owned(),
                rt::JsonValue::Arr(provenance),
            ),
            (
                "input_schema_identity".to_owned(),
                rt::JsonValue::Arr(
                    self.input_schema_identity
                        .iter()
                        .cloned()
                        .map(rt::JsonValue::Str)
                        .collect(),
                ),
            ),
            (
                "output_schema_identity".to_owned(),
                opt_json_str(self.output_schema_identity.as_deref()),
            ),
            (
                "failure_phases".to_owned(),
                rt::JsonValue::Arr(
                    self.failure_phases
                        .iter()
                        .map(|s| rt::JsonValue::Str((*s).to_owned()))
                        .collect(),
                ),
            ),
            (
                "auth".to_owned(),
                rt::JsonValue::Str(operation.auth_basis().status.clone()),
            ),
            (
                "params_type_id".to_owned(),
                rt::JsonValue::Str(operation.params().to_owned()),
            ),
            (
                "input_type_id".to_owned(),
                opt_json_str(operation.input().map(|body| body.type_id.as_str())),
            ),
            (
                "output_type_id".to_owned(),
                opt_json_str(operation.output().map(|body| body.type_id.as_str())),
            ),
            (
                "message_type_id".to_owned(),
                opt_json_str(operation.message().map(|body| body.type_id.as_str())),
            ),
        ])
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
                let origins = adapter::origins_for(type_id).map_err(|cause| {
                    WireFailure::local(identity, stage, "adapter_load", cause.to_string())
                        .with_source(cause)
                })?;
                input_provenance.extend(origins);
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

    fn exact(value: Value) -> rt::JsonValue {
        rt::decode_json(&value.to_string()).unwrap()
    }

    #[test]
    fn wire_materializes_defaults_and_preserves_repeated_query_values() {
        let cx = crate::initialize_lexicon().unwrap();
        let request = encode_request(
            cx,
            "app.bsky.feed.getTimeline",
            exact(serde_json::json!({})),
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
            exact(serde_json::json!({"uris":supplied})),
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
            exact(serde_json::json!({"cursor":7})),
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
            exact(serde_json::json!({"limit":101})),
            WireBody::Empty,
            None
        )
        .is_err());
        for unknown in [
            serde_json::json!(true),
            Value::Null,
            serde_json::json!({"nested":[]}),
            serde_json::json!([null]),
        ] {
            let request = encode_request(
                cx,
                "app.bsky.feed.getTimeline",
                exact(serde_json::json!({"future":unknown,"cursor":"next"})),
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
        let body = exact(serde_json::json!({"identifier":"alice.test", "password":"secret"}));
        let request = encode_request(
            cx,
            "com.atproto.server.createSession",
            exact(serde_json::json!({})),
            WireBody::Json(body.clone()),
            None,
        )
        .unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.content_type, Some("application/json"));
        assert_eq!(
            necoherence::exact_json::parse_json_text(
                std::str::from_utf8(request.body.bytes()).unwrap()
            )
            .unwrap(),
            body
        );
        let bytes = [0, 1, 0xff, 0x80];
        let request = encode_request(
            cx,
            "com.atproto.repo.uploadBlob",
            exact(serde_json::json!({})),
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
                exact(serde_json::json!({})),
                WireBody::Bytes(&bytes),
                content_type,
            )
            .unwrap_err();
            assert_eq!(failure.condition, "content-type-required");
        }
        let failure = encode_request(
            cx,
            "com.atproto.server.createSession",
            exact(serde_json::json!({})),
            WireBody::Json(body),
            Some("text/plain"),
        )
        .unwrap_err();
        assert_eq!(failure.condition, "content-type-mismatch");
        match decode_output(
            cx,
            "com.atproto.sync.getRepo",
            Some("application/vnd.ipld.car"),
            &bytes,
        )
        .unwrap()
        {
            WireBody::Bytes(actual) => assert_eq!(actual, bytes),
            body => panic!("expected opaque output, got {body:?}"),
        }
        match decode_output(
            cx,
            "com.atproto.identity.resolveHandle",
            Some("application/json"),
            br#"{"did":"did:plc:abcdefghijklmnopqrstuvwx"}"#,
        )
        .unwrap()
        {
            WireBody::Json(value) => {
                let codec = value_codec(value.type_id()).unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&codec.encode(cx, value).unwrap()).unwrap(),
                    serde_json::json!({"did":"did:plc:abcdefghijklmnopqrstuvwx"})
                );
            }
            body => panic!("expected typed JSON output, got {body:?}"),
        }
        assert!(decode_output(
            cx,
            "com.atproto.identity.resolveHandle",
            Some("application/json"),
            br#"{"did":7}"#
        )
        .is_err());
        let raw = br#"{"preferences":[],"did":"did:plc:abcdefghijklmnopqrstuvwx"}"#;
        let value = match decode_output(
            cx,
            "app.bsky.actor.getPreferences",
            Some("application/json"),
            raw,
        )
        .unwrap()
        {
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
        let failure = decode_output(
            cx,
            "com.atproto.server.getSession",
            Some("application/json"),
            raw,
        )
        .unwrap_err();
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
                exact(
                    serde_json::json!({"kind":"declared_error", "operation_identity":identity, "error":"RecordNotFound", "message":"missing"})
                )
            );
        }
        let bytes = br#"{"error":"FutureError"}"#;
        let unknown =
            decode_error(cx, identity, 503, "application/json; charset=utf-8", bytes).unwrap();
        assert_eq!(
            unknown.to_normalized_json(),
            exact(
                serde_json::json!({"kind":"unknown_error", "operation_identity":identity, "error":"FutureError", "message":null, "status":503, "raw_body":hex(bytes)})
            )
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
                exact(
                    serde_json::json!({"kind":"schema_violation", "operation_identity":identity, "field":field, "condition":condition, "status":400, "raw_body":hex(bytes)})
                )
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
                exact(
                    serde_json::json!({"kind":"non_json_failure", "operation_identity":identity, "status":502, "raw_body":hex(bytes)})
                )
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
            assert!(adapter::type_descriptor(value.descriptor.params())
                .unwrap()
                .is_some());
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
