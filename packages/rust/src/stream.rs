use crate::adapter::Context;
use crate::adapter::{self, Origin};
use crate::drisl::{
    decode_exact, decode_prefix, failure, hex, CborProfile, DecodeFailure, DrislValue,
};
use crate::wire::{value_codec, CodecFailure};
use necoherence::semantic_codegen_runtime::RuntimeFailure;
use necoherence::semantic_types::PathStep;
use serde_json::{json, Value};
use std::fmt;

const OPERATION: &str = "com.atproto.sync.subscribeRepos";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawStreamFrame<'a> {
    pub op: i128,
    pub t: Option<&'a str>,
    pub payload: &'a [u8],
}

impl RawStreamFrame<'_> {
    pub fn to_normalized_json(&self) -> String {
        format!(
            "{{\"kind\":\"frame\",\"op\":{},\"t\":{},\"payload\":{}}}",
            self.op,
            json!(self.t),
            json!(hex(self.payload))
        )
    }
}

#[derive(Debug, PartialEq)]
pub enum StreamMessage<'a> {
    Message {
        variant: &'a str,
        value: Value,
    },
    Error {
        error: &'a str,
        message: Option<&'a str>,
    },
    Ignored {
        op: i128,
        t: Option<&'a str>,
    },
}

impl StreamMessage<'_> {
    pub fn to_normalized_json(&self) -> String {
        match self {
            Self::Message { variant, value } => {
                json!({"kind":"message", "variant":variant, "value":value}).to_string()
            }
            Self::Error { error, message } => {
                json!({"kind":"error", "error":error, "message":message}).to_string()
            }
            Self::Ignored { op, t } => {
                format!("{{\"kind\":\"ignored\",\"op\":{},\"t\":{}}}", op, json!(t))
            }
        }
    }
}

#[derive(Debug)]
pub enum MessageFailure {
    Structural(DecodeFailure),
    Codec(CodecFailure),
    Adapter(crate::AdapterInitializationFailure),
    SchemaFailure {
        path: String,
        type_id: String,
        source_evidence: Vec<Origin>,
        cause: RuntimeFailure,
    },
}

impl MessageFailure {
    pub fn to_normalized_json(&self) -> Value {
        match self {
            Self::Structural(failure) => failure.to_normalized_json(),
            Self::Codec(cause) => {
                json!({"kind":"failure", "operation":OPERATION, "phase":"message", "condition":"codec_lookup", "observed":cause.to_string()})
            }
            Self::Adapter(cause) => {
                json!({"kind":"failure", "operation":OPERATION, "phase":"message", "condition":"adapter_initialization", "observed":cause.to_string()})
            }
            Self::SchemaFailure { path, .. } => json!({
                "kind": "failure", "operation": OPERATION, "phase": "message",
                "condition": "schema_violation", "offset": null, "path": path,
            }),
        }
    }

    fn schema(type_id: &str, cause: RuntimeFailure) -> Self {
        let mut path = String::new();
        if let RuntimeFailure::Validation(
            necoherence::semantic_validation::ValidationFailure::Value(failure),
        ) = &cause
        {
            for step in &failure.value_path {
                match step {
                    PathStep::Field(name) => {
                        path.push('/');
                        for character in name.chars() {
                            match character {
                                '~' => path.push_str("~0"),
                                '/' => path.push_str("~1"),
                                character => path.push(character),
                            }
                        }
                    }
                    PathStep::Index(index) => {
                        path.push('/');
                        path.push_str(&index.to_string());
                    }
                    PathStep::Variant(_) => {}
                }
            }
        }
        Self::SchemaFailure {
            path,
            type_id: type_id.to_owned(),
            source_evidence: adapter::origins_for(type_id),
            cause,
        }
    }
}

impl From<DecodeFailure> for MessageFailure {
    fn from(failure: DecodeFailure) -> Self {
        Self::Structural(failure)
    }
}

impl fmt::Display for MessageFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Structural(failure) => failure.fmt(formatter),
            Self::SchemaFailure { path, cause, .. } => write!(
                formatter,
                "{OPERATION}: message: schema_violation at {path}: {cause}"
            ),
            Self::Codec(cause) => cause.fmt(formatter),
            Self::Adapter(cause) => cause.fmt(formatter),
        }
    }
}

impl std::error::Error for MessageFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Structural(failure) => failure,
            Self::SchemaFailure { cause, .. } => cause,
            Self::Codec(cause) => cause,
            Self::Adapter(cause) => cause,
        })
    }
}

pub fn decode_frame(bytes: &[u8]) -> Result<RawStreamFrame<'_>, DecodeFailure> {
    let (header, payload_start) =
        decode_prefix(bytes, OPERATION, "frame_header", 0, CborProfile::Drisl)?;
    if !matches!(header, DrislValue::Map(_)) {
        return Err(failure(
            OPERATION,
            "frame_header",
            "invalid_frame_header",
            None,
        ));
    }
    let op = match header.get("op") {
        Some(DrislValue::Integer(op)) => *op,
        _ => {
            return Err(failure(
                OPERATION,
                "frame_header",
                "invalid_frame_header",
                None,
            ))
        }
    };
    let t = match header.get("t") {
        None => None,
        Some(DrislValue::String(t)) => Some(*t),
        _ => {
            return Err(failure(
                OPERATION,
                "frame_header",
                "invalid_frame_header",
                None,
            ))
        }
    };
    if op == 1 && t.is_none() {
        return Err(failure(OPERATION, "frame_header", "missing_type", None));
    }
    let payload = &bytes[payload_start..];
    decode_exact(
        payload,
        OPERATION,
        "frame_payload",
        payload_start,
        CborProfile::Drisl,
    )?;
    Ok(RawStreamFrame { op, t, payload })
}

pub(crate) fn rejected_sequence(frame: &RawStreamFrame<'_>) -> Option<i128> {
    if frame.op != 1 || frame.t == Some("#info") {
        return None;
    }
    let payload = decode_exact(frame.payload, OPERATION, "message", 0, CborProfile::Drisl).ok()?;
    match payload.get("seq") {
        Some(DrislValue::Integer(value)) => Some(*value),
        _ => None,
    }
}

pub enum NativeStreamMessage {
    Message {
        value: crate::lexicon::com_atproto_sync_subscribeRepos__defs_main_message_schema,
        sequence: Option<necoherence::exact_json::JsonValue>,
        origins: Vec<Origin>,
    },
    Error {
        error: String,
        message: Option<String>,
    },
    Ignored {
        op: i128,
        t: Option<String>,
    },
}

pub fn decode_native_message(
    cx: &Context,
    frame: &RawStreamFrame<'_>,
) -> Result<NativeStreamMessage, MessageFailure> {
    let (message, decoded) = decode_message_inner(cx, frame)?;
    match message {
        StreamMessage::Message { value, variant } => {
            let library = crate::initialize_adapter().map_err(MessageFailure::Adapter)?;
            let type_id = &library
                .subscription(OPERATION)
                .ok_or_else(|| {
                    MessageFailure::Codec(CodecFailure::UnknownType {
                        type_id: OPERATION.into(),
                    })
                })?
                .message
                .type_id;
            let sequence = if variant == "#info" {
                None
            } else {
                value
                    .get("seq")
                    .map(|value| {
                        necoherence::exact_json::parse_json_text(&value.to_string()).map_err(|_| {
                            MessageFailure::Structural(failure(
                                OPERATION,
                                "message",
                                "integer_projection",
                                None,
                            ))
                        })
                    })
                    .transpose()?
            };
            let decoded = decoded.ok_or_else(|| {
                MessageFailure::Structural(failure(OPERATION, "message", "native_projection", None))
            })?;
            let value = adapter::extract_1817(decoded)
                .map_err(|cause| MessageFailure::schema(type_id, cause))?;
            Ok(NativeStreamMessage::Message {
                value,
                sequence,
                origins: adapter::origins_for(type_id),
            })
        }
        StreamMessage::Error { error, message } => Ok(NativeStreamMessage::Error {
            error: error.into(),
            message: message.map(str::to_owned),
        }),
        StreamMessage::Ignored { op, t } => Ok(NativeStreamMessage::Ignored {
            op,
            t: t.map(str::to_owned),
        }),
    }
}

pub fn decode_message<'a>(
    cx: &Context,
    frame: &RawStreamFrame<'a>,
) -> Result<StreamMessage<'a>, MessageFailure> {
    decode_message_inner(cx, frame).map(|(message, _)| message)
}

fn decode_message_inner<'a>(
    cx: &Context,
    frame: &RawStreamFrame<'a>,
) -> Result<(StreamMessage<'a>, Option<adapter::DecodedValue>), MessageFailure> {
    let library = crate::initialize_adapter().map_err(MessageFailure::Adapter)?;
    let subscription = library.subscription(OPERATION).ok_or_else(|| {
        MessageFailure::Codec(CodecFailure::UnknownType {
            type_id: OPERATION.to_owned(),
        })
    })?;
    let type_id = &subscription.message.type_id;
    let descriptor = adapter::type_descriptor(type_id).ok_or_else(|| {
        MessageFailure::Codec(CodecFailure::UnknownType {
            type_id: type_id.clone(),
        })
    })?;
    let known_type = frame.t.is_some_and(|variant| {
        descriptor
            .wire_tags
            .contains(&format!("{}{variant}", subscription.identity).as_str())
    });
    if frame.op != -1 && (frame.op != 1 || !known_type) {
        return Ok((
            StreamMessage::Ignored {
                op: frame.op,
                t: frame.t,
            },
            None,
        ));
    }
    let payload = decode_exact(frame.payload, OPERATION, "message", 0, CborProfile::Drisl)?;
    if frame.op == -1 {
        payload.validate_at_model(OPERATION)?;
        if !matches!(payload, DrislValue::Map(_)) {
            return Err(failure(OPERATION, "message", "invalid_payload", None).into());
        }
        let error = match payload.get("error") {
            Some(DrislValue::String(error)) => *error,
            _ => return Err(failure(OPERATION, "message", "invalid_error", None).into()),
        };
        let message = match payload.get("message") {
            None => None,
            Some(DrislValue::String(message)) => Some(*message),
            _ => return Err(failure(OPERATION, "message", "invalid_error", None).into()),
        };
        Ok((StreamMessage::Error { error, message }, None))
    } else {
        let mut value = payload.to_at_json(OPERATION)?;
        if !matches!(payload, DrislValue::Map(_)) {
            return Err(failure(OPERATION, "message", "invalid_payload", None).into());
        }
        match frame.t {
            Some(variant) => {
                let members = value.as_object_mut().ok_or_else(|| {
                    MessageFailure::Structural(failure(
                        OPERATION,
                        "message",
                        "invalid_payload",
                        None,
                    ))
                })?;
                let original_tag = members.insert(
                    "$type".to_owned(),
                    Value::String(format!("{OPERATION}{variant}")),
                );
                let text = value.to_string();
                let decoded = value_codec(type_id)
                    .map_err(MessageFailure::Codec)?
                    .decode(cx, &text)
                    .map_err(|cause| MessageFailure::schema(type_id, cause))?;
                if let Value::Object(members) = &mut value {
                    match original_tag {
                        Some(tag) => {
                            members.insert("$type".to_owned(), tag);
                        }
                        None => {
                            members.remove("$type");
                        }
                    }
                }
                Ok((StreamMessage::Message { variant, value }, Some(decoded)))
            }
            None => Err(failure(OPERATION, "frame_header", "missing_type", None).into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cbor(value: &DrislValue<'_>) -> Vec<u8> {
        fn sized(major: u8, length: usize) -> Vec<u8> {
            if length < 24 {
                vec![major | length as u8]
            } else {
                vec![major | 24, u8::try_from(length).unwrap()]
            }
        }
        match value {
            DrislValue::Null => vec![0xf6],
            DrislValue::Boolean(value) => vec![if *value { 0xf5 } else { 0xf4 }],
            DrislValue::Integer(value) => sized(0, usize::try_from(*value).unwrap()),
            DrislValue::String(value) => {
                let mut bytes = sized(0x60, value.len());
                bytes.extend_from_slice(value.as_bytes());
                bytes
            }
            DrislValue::Bytes(value) => {
                let mut bytes = sized(0x40, value.len());
                bytes.extend_from_slice(value);
                bytes
            }
            DrislValue::Link(value) => {
                let mut bytes = vec![0xd8, 42];
                bytes.extend(sized(0x40, value.len() + 1));
                bytes.push(0);
                bytes.extend_from_slice(value);
                bytes
            }
            DrislValue::List(values) => {
                let mut bytes = sized(0x80, values.len());
                for value in values {
                    bytes.extend(cbor(value));
                }
                bytes
            }
            DrislValue::Map(fields) => {
                let mut fields: Vec<_> = fields.iter().collect();
                fields.sort_by(|(left, _), (right, _)| {
                    left.len()
                        .cmp(&right.len())
                        .then_with(|| left.as_bytes().cmp(right.as_bytes()))
                });
                let mut bytes = sized(0xa0, fields.len());
                for (name, value) in fields {
                    bytes.extend(cbor(&DrislValue::String(name)));
                    bytes.extend(cbor(value));
                }
                bytes
            }
            DrislValue::Float(_) => panic!("integer-only test values"),
        }
    }

    #[test]
    fn stream_decodes_every_declared_message_variant_through_type_id_dispatch() {
        use DrislValue::{Boolean, Bytes, Integer, Link, List, Map, Null, String};
        let mut cid = [0u8; 36];
        cid[..4].copy_from_slice(&[1, 0x71, 0x12, 0x20]);
        let did = "did:plc:abcdefghijklmnopqrstuvwx";
        let time = "2026-10-05T00:00:00Z";
        let messages = [
            (
                "#commit",
                Map(vec![
                    ("seq", Integer(1)),
                    ("rebase", Boolean(false)),
                    ("tooBig", Boolean(false)),
                    ("repo", String(did)),
                    ("commit", Link(&cid)),
                    ("rev", String("3jzfcijpj2z2a")),
                    ("since", Null),
                    ("blocks", Bytes(&[])),
                    ("ops", List(vec![])),
                    ("blobs", List(vec![])),
                    ("time", String(time)),
                ]),
            ),
            (
                "#sync",
                Map(vec![
                    ("seq", Integer(2)),
                    ("did", String(did)),
                    ("blocks", Bytes(&[])),
                    ("rev", String("3jzfcijpj2z2a")),
                    ("time", String(time)),
                ]),
            ),
            (
                "#identity",
                Map(vec![
                    ("seq", Integer(3)),
                    ("did", String(did)),
                    ("time", String(time)),
                ]),
            ),
            (
                "#account",
                Map(vec![
                    ("seq", Integer(4)),
                    ("did", String(did)),
                    ("time", String(time)),
                    ("active", Boolean(true)),
                ]),
            ),
            ("#info", Map(vec![("name", String("OutdatedCursor"))])),
        ];
        let library = crate::initialize_adapter().unwrap();
        let subscription = library.subscription(OPERATION).unwrap();
        let descriptor = adapter::type_descriptor(&subscription.message.type_id).unwrap();
        assert_eq!(descriptor.wire_tags.len(), messages.len());
        for (variant, value) in messages {
            let bytes = frame_bytes(1, Some(variant), &cbor(&value));
            let actual = decode_message(&decode_frame(&bytes).unwrap()).unwrap();
            assert_eq!(
                actual,
                StreamMessage::Message {
                    variant,
                    value: value.to_at_json(OPERATION).unwrap()
                }
            );
            let bytes = frame_bytes(1, Some(variant), &[0xa0]);
            assert!(matches!(
                decode_message(&decode_frame(&bytes).unwrap()),
                Err(MessageFailure::SchemaFailure { .. })
            ));
        }
    }

    fn decode_message<'a>(frame: &RawStreamFrame<'a>) -> Result<StreamMessage<'a>, MessageFailure> {
        let cx = crate::initialize_lexicon().unwrap();
        super::decode_message(cx, frame)
    }

    fn structural_failure(failure: MessageFailure) -> DecodeFailure {
        match failure {
            MessageFailure::Structural(failure) => failure,
            failure => panic!("expected structural failure, got {failure:?}"),
        }
    }

    fn frame_bytes(op: u8, t: Option<&str>, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        if let Some(t) = t {
            bytes.extend_from_slice(&[0xa2, 0x61, b't', 0x60 | t.len() as u8]);
            bytes.extend_from_slice(t.as_bytes());
        } else {
            bytes.push(0xa1);
        }
        bytes.extend_from_slice(&[0x62, b'o', b'p', op]);
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn stream_keeps_payload_bytes_and_dispatches_known_and_unknown_variants() {
        let payload = &[
            0xa2, 0x61, b'x', 0x41, 0xff, 0x64, b'n', b'a', b'm', b'e', 0x61, b'v',
        ];
        let bytes = frame_bytes(1, Some("#info"), payload);
        let frame = decode_frame(&bytes).unwrap();
        assert_eq!(frame.payload, payload);
        assert_eq!(
            serde_json::from_str::<Value>(&frame.to_normalized_json()).unwrap(),
            json!({"kind":"frame","op":1,"t":"#info","payload":hex(payload)})
        );
        assert_eq!(
            decode_message(&frame).unwrap(),
            StreamMessage::Message {
                variant: "#info",
                value: json!({"name":"v","x":{"$bytes":"/w"}})
            }
        );
        for (op, t) in [(2, Some("#commit")), (1, Some("#future")), (0x21, None)] {
            let bytes = frame_bytes(op, t, &[0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]);
            let frame = decode_frame(&bytes).unwrap();
            assert_eq!(
                decode_message(&frame).unwrap(),
                StreamMessage::Ignored { op: frame.op, t }
            );
        }
    }

    #[test]
    fn stream_restores_error_and_optional_message() {
        let bytes = frame_bytes(
            0x20,
            None,
            &[
                0xa1, 0x65, b'e', b'r', b'r', b'o', b'r', 0x63, b'b', b'a', b'd',
            ],
        );
        assert_eq!(
            decode_message(&decode_frame(&bytes).unwrap()).unwrap(),
            StreamMessage::Error {
                error: "bad",
                message: None
            }
        );
        let bytes = frame_bytes(
            0x20,
            None,
            &[
                0xa2, 0x65, b'e', b'r', b'r', b'o', b'r', 0x63, b'b', b'a', b'd', 0x67, b'm', b'e',
                b's', b's', b'a', b'g', b'e', 0x61, b'x',
            ],
        );
        assert_eq!(
            decode_message(&decode_frame(&bytes).unwrap()).unwrap(),
            StreamMessage::Error {
                error: "bad",
                message: Some("x")
            }
        );
    }

    #[test]
    fn stream_distinguishes_framing_syntax_and_at_model_failures() {
        assert_eq!(
            decode_frame(&frame_bytes(1, None, &[0xa0]))
                .unwrap_err()
                .condition,
            "missing_type"
        );
        let bytes = frame_bytes(1, Some("#commit"), &[0xa0, 0xa0]);
        let error = decode_frame(&bytes).unwrap_err();
        assert_eq!(
            (error.phase, error.condition, error.offset),
            ("frame_payload", "trailing_bytes", Some(bytes.len() - 1))
        );
        let bytes = frame_bytes(1, Some("#commit"), &[0x61]);
        let error = decode_frame(&bytes).unwrap_err();
        assert_eq!(
            (error.phase, error.condition, error.offset),
            ("frame_payload", "truncated_cbor", Some(bytes.len() - 1))
        );
        let bytes = frame_bytes(1, Some("#commit"), &[0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            structural_failure(decode_message(&decode_frame(&bytes).unwrap()).unwrap_err())
                .condition,
            "float_not_allowed"
        );
        let bytes = frame_bytes(
            1,
            Some("#commit"),
            &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        );
        let error = structural_failure(decode_message(&decode_frame(&bytes).unwrap()).unwrap_err());
        assert_eq!(
            (error.phase, error.condition, error.offset),
            ("message", "integer_range", None)
        );
        let bytes = frame_bytes(1, Some("#commit"), &[0xf6]);
        assert_eq!(
            structural_failure(decode_message(&decode_frame(&bytes).unwrap()).unwrap_err())
                .condition,
            "invalid_payload"
        );
        let bytes = frame_bytes(0x20, None, &[0xa0]);
        assert_eq!(
            structural_failure(decode_message(&decode_frame(&bytes).unwrap()).unwrap_err())
                .condition,
            "invalid_error"
        );
    }

    #[test]
    fn stream_checks_unknown_frames_syntax_before_ignoring_them() {
        let bytes = frame_bytes(1, Some("#future"), &[0xc1, 0]);
        assert_eq!(decode_frame(&bytes).unwrap_err().condition, "invalid_tag");
        let bytes = frame_bytes(
            1,
            Some("#future"),
            &[0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        );
        assert_eq!(
            decode_message(&decode_frame(&bytes).unwrap()).unwrap(),
            StreamMessage::Ignored {
                op: 1,
                t: Some("#future")
            }
        );
        let bytes = frame_bytes(
            0x20,
            None,
            &[0xa1, 0x61, b'x', 0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0],
        );
        assert_eq!(
            structural_failure(decode_message(&decode_frame(&bytes).unwrap()).unwrap_err())
                .condition,
            "float_not_allowed"
        );
    }

    #[test]
    fn stream_preserves_unknown_op_beyond_signed64_in_normalized_json() {
        let mut bytes = frame_bytes(0x3b, None, &[]);
        bytes.extend_from_slice(&u64::MAX.to_be_bytes());
        bytes.push(0xa0);
        let frame = decode_frame(&bytes).unwrap();
        assert_eq!(frame.op, -18446744073709551616i128);
        assert_eq!(
            frame.to_normalized_json(),
            "{\"kind\":\"frame\",\"op\":-18446744073709551616,\"t\":null,\"payload\":\"a0\"}"
        );
        assert_eq!(
            decode_message(&frame).unwrap().to_normalized_json(),
            "{\"kind\":\"ignored\",\"op\":-18446744073709551616,\"t\":null}"
        );
    }

    #[test]
    fn stream_rejects_schema_violations_with_original_failure_and_payload_path() {
        use necoherence::semantic_types::ValueCondition;
        for (payload, expected) in [
            (&[0xa0][..], ValueCondition::MissingRequired),
            (
                &[0xa1, 0x64, b'n', b'a', b'm', b'e', 1][..],
                ValueCondition::WrongValueKind("string".to_owned()),
            ),
        ] {
            let bytes = frame_bytes(1, Some("#info"), payload);
            let error = decode_message(&decode_frame(&bytes).unwrap()).unwrap_err();
            assert_eq!(
                error.to_normalized_json(),
                json!({
                    "kind":"failure", "operation":OPERATION, "phase":"message",
                    "condition":"schema_violation", "offset":null, "path":"/name",
                })
            );
            match error {
                MessageFailure::SchemaFailure {
                    path,
                    type_id,
                    source_evidence,
                    cause:
                        RuntimeFailure::Validation(
                            necoherence::semantic_validation::ValidationFailure::Value(failure),
                        ),
                } => {
                    assert_eq!(path, "/name");
                    assert_eq!(failure.condition, expected);
                    assert_eq!(
                        type_id,
                        crate::initialize_adapter()
                            .unwrap()
                            .subscription(OPERATION)
                            .unwrap()
                            .message
                            .type_id
                    );
                    assert!(!source_evidence.is_empty());
                    assert!(source_evidence.iter().all(|origin| !origin
                        .source
                        .repository
                        .is_empty()
                        && !origin.source.revision.is_empty()
                        && !origin.source.path.is_empty()
                        && !origin.locator.is_empty()));
                }
                error => panic!("expected schema failure, got {error:?}"),
            }
        }
    }
}
