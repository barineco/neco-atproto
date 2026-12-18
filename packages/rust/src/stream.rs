use crate::adapter::Context;
use crate::adapter::{self, Origin};
use crate::drisl::{
    atproto_bytes_policy, decode_exact, decode_prefix, failure, hex, CborProfile, DecodeFailure,
    DrislValue,
};
use crate::lexicon::WireValue;
use crate::wire::{value_codec, CodecFailure};
use necoherence::exact_json::JsonValue;
use necoherence::semantic_codegen_runtime::{self as rt, RuntimeFailure};
use necoherence::semantic_types::{BytesPolicy, PathStep};
use serde_json::json;
use std::fmt;

const OPERATION: &str = "com.atproto.sync.subscribeRepos";

pub type SubscribeReposMessage =
    crate::lexicon::com_atproto_sync_subscribeRepos__defs_main_message_schema;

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

/// ```compile_fail,E0026
/// fn check(m: neco_atproto::stream::StreamMessage<'_>) { if let neco_atproto::stream::StreamMessage::Message { sequence, .. } = m { let _ = sequence; } }
/// ```
#[derive(Debug)]
pub enum StreamMessage<'a> {
    Message {
        variant: &'a str,
        value: SubscribeReposMessage,
        origins: Vec<Origin>,
        original_type: Option<String>,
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

pub fn message_seq(message: &SubscribeReposMessage) -> Option<i64> {
    let seq = match message {
        SubscribeReposMessage::com_atproto_sync_subscribeRepos_commit(commit) => &commit.seq,
        SubscribeReposMessage::com_atproto_sync_subscribeRepos_sync(sync) => &sync.seq,
        SubscribeReposMessage::com_atproto_sync_subscribeRepos_identity(identity) => &identity.seq,
        SubscribeReposMessage::com_atproto_sync_subscribeRepos_account(account) => &account.seq,
        SubscribeReposMessage::com_atproto_sync_subscribeRepos_info(_)
        | SubscribeReposMessage::otherwise(_) => return None,
    };
    seq.to_string().parse::<i64>().ok()
}

fn restore_original_type(wire: &mut JsonValue, original_type: Option<&str>) {
    if let JsonValue::Obj(members) = wire {
        members.retain(|(key, _)| key != "$type");
        if let Some(tag) = original_type {
            members.push(("$type".to_owned(), JsonValue::Str(tag.to_owned())));
        }
    }
}

fn normalize_bytes_wire(
    value: &mut JsonValue,
) -> Result<(), crate::adapter::AdapterRuntimeFailure> {
    let policy = atproto_bytes_policy();
    let mut path = Vec::new();
    normalize_bytes_wire_with_policy(&policy, value, &mut path)
}

fn normalize_bytes_wire_with_policy(
    policy: &BytesPolicy,
    value: &mut JsonValue,
    path: &mut Vec<String>,
) -> Result<(), crate::adapter::AdapterRuntimeFailure> {
    match value {
        JsonValue::Obj(members) => {
            if let [(key, JsonValue::Str(encoded))] = members.as_mut_slice() {
                if key == "$bytes" {
                    let decoded = rt::base64_decode(policy, encoded).map_err(|source| {
                        let mut operand_path = path.clone();
                        operand_path.push(key.clone());
                        crate::adapter::AdapterRuntimeFailure::Bytes {
                            operand_path,
                            source,
                        }
                    })?;
                    *encoded = rt::base64_encode(policy, &decoded);
                    return Ok(());
                }
            }
            for (key, member) in members {
                path.push(key.clone());
                normalize_bytes_wire_with_policy(policy, member, path)?;
                path.pop();
            }
            Ok(())
        }
        JsonValue::Arr(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                path.push(index.to_string());
                normalize_bytes_wire_with_policy(policy, item, path)?;
                path.pop();
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

impl StreamMessage<'_> {
    pub fn seq(&self) -> Option<i64> {
        match self {
            Self::Message { value, .. } => message_seq(value),
            Self::Error { .. } | Self::Ignored { .. } => None,
        }
    }

    pub fn to_normalized_json(
        &self,
        cx: &Context,
    ) -> Result<String, crate::adapter::AdapterRuntimeFailure> {
        match self {
            Self::Message {
                variant,
                value,
                original_type,
                ..
            } => {
                let wire_cx = cx.wire_context()?;
                let mut wire = value
                    .write_wire(&wire_cx)
                    .map_err(crate::adapter::AdapterRuntimeFailure::Runtime)?;
                restore_original_type(&mut wire, original_type.as_deref());
                normalize_bytes_wire(&mut wire)?;
                let normalized = JsonValue::Obj(vec![
                    ("kind".to_owned(), JsonValue::Str("message".to_owned())),
                    ("variant".to_owned(), JsonValue::Str((*variant).to_owned())),
                    ("value".to_owned(), wire),
                ]);
                rt::encode_json(&normalized).map_err(crate::adapter::AdapterRuntimeFailure::Number)
            }
            Self::Error { error, message } => {
                Ok(json!({"kind":"error", "error":error, "message":message}).to_string())
            }
            Self::Ignored { op, t } => Ok(format!(
                "{{\"kind\":\"ignored\",\"op\":{},\"t\":{}}}",
                op,
                json!(t)
            )),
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
        cause: crate::adapter::AdapterRuntimeFailure,
    },
}

impl MessageFailure {
    pub fn to_normalized_json(&self) -> JsonValue {
        match self {
            Self::Structural(failure) => failure.to_normalized_json(),
            Self::Codec(cause) => JsonValue::Obj(vec![
                ("kind".to_owned(), JsonValue::Str("failure".to_owned())),
                ("operation".to_owned(), JsonValue::Str(OPERATION.to_owned())),
                ("phase".to_owned(), JsonValue::Str("message".to_owned())),
                (
                    "condition".to_owned(),
                    JsonValue::Str("codec_lookup".to_owned()),
                ),
                ("observed".to_owned(), JsonValue::Str(cause.to_string())),
            ]),
            Self::Adapter(cause) => JsonValue::Obj(vec![
                ("kind".to_owned(), JsonValue::Str("failure".to_owned())),
                ("operation".to_owned(), JsonValue::Str(OPERATION.to_owned())),
                ("phase".to_owned(), JsonValue::Str("message".to_owned())),
                (
                    "condition".to_owned(),
                    JsonValue::Str("adapter_initialization".to_owned()),
                ),
                ("observed".to_owned(), JsonValue::Str(cause.to_string())),
            ]),
            Self::SchemaFailure { path, .. } => JsonValue::Obj(vec![
                ("kind".to_owned(), JsonValue::Str("failure".to_owned())),
                ("operation".to_owned(), JsonValue::Str(OPERATION.to_owned())),
                ("phase".to_owned(), JsonValue::Str("message".to_owned())),
                (
                    "condition".to_owned(),
                    JsonValue::Str("schema_violation".to_owned()),
                ),
                ("offset".to_owned(), JsonValue::Null),
                ("path".to_owned(), JsonValue::Str(path.clone())),
            ]),
        }
    }

    fn schema(type_id: &str, cause: crate::adapter::AdapterRuntimeFailure) -> Self {
        let mut path = String::new();
        if let crate::adapter::AdapterRuntimeFailure::Runtime(RuntimeFailure::Validation(
            necoherence::semantic_validation::ValidationFailure::Value(failure),
        )) = &cause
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
        let source_evidence = match adapter::origins_for(type_id) {
            Ok(origins) => origins,
            Err(load_err) => {
                return Self::Adapter(crate::AdapterInitializationFailure::from_load(load_err))
            }
        };
        Self::SchemaFailure {
            path,
            type_id: type_id.to_owned(),
            source_evidence,
            cause,
        }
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
    let payload = bytes.get(payload_start..).ok_or_else(|| {
        failure(
            OPERATION,
            "frame_header",
            "invalid_frame_header",
            Some(payload_start),
        )
    })?;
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

pub fn decode_message<'a>(
    cx: &Context,
    frame: &RawStreamFrame<'a>,
) -> Result<StreamMessage<'a>, MessageFailure> {
    let library = crate::initialize_adapter().map_err(MessageFailure::Adapter)?;
    let subscription = library.subscription(OPERATION).ok_or_else(|| {
        MessageFailure::Codec(CodecFailure::UnknownType {
            type_id: OPERATION.to_owned(),
        })
    })?;
    let type_id = &subscription.message.type_id;
    let descriptor = adapter::type_descriptor(type_id)
        .map_err(|cause| {
            MessageFailure::Adapter(crate::AdapterInitializationFailure::from_load(cause))
        })?
        .ok_or_else(|| {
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
        return Ok(StreamMessage::Ignored {
            op: frame.op,
            t: frame.t,
        });
    }
    let payload = decode_exact(frame.payload, OPERATION, "message", 0, CborProfile::Drisl)
        .map_err(MessageFailure::Structural)?;
    if frame.op == -1 {
        payload
            .validate_at_model(OPERATION)
            .map_err(MessageFailure::Structural)?;
        if !matches!(payload, DrislValue::Map(_)) {
            return Err(MessageFailure::Structural(failure(
                OPERATION,
                "message",
                "invalid_payload",
                None,
            )));
        }
        let error = match payload.get("error") {
            Some(DrislValue::String(error)) => *error,
            _ => {
                return Err(MessageFailure::Structural(failure(
                    OPERATION,
                    "message",
                    "invalid_error",
                    None,
                )))
            }
        };
        let message = match payload.get("message") {
            None => None,
            Some(DrislValue::String(message)) => Some(*message),
            _ => {
                return Err(MessageFailure::Structural(failure(
                    OPERATION,
                    "message",
                    "invalid_error",
                    None,
                )))
            }
        };
        Ok(StreamMessage::Error { error, message })
    } else {
        let mut value = payload
            .to_at_exact_json(OPERATION)
            .map_err(MessageFailure::Structural)?;
        if !matches!(payload, DrislValue::Map(_)) {
            return Err(MessageFailure::Structural(failure(
                OPERATION,
                "message",
                "invalid_payload",
                None,
            )));
        }
        match frame.t {
            Some(variant) => {
                let JsonValue::Obj(ref mut members) = value else {
                    return Err(MessageFailure::Structural(failure(
                        OPERATION,
                        "message",
                        "invalid_payload",
                        None,
                    )));
                };
                let mut original_type: Option<String> = None;
                let mut non_string_type = false;
                members.retain(|(key, entry)| {
                    if key == "$type" {
                        match entry {
                            JsonValue::Str(tag) => original_type = Some(tag.clone()),
                            _ => non_string_type = true,
                        }
                        non_string_type
                    } else {
                        true
                    }
                });
                if !non_string_type {
                    members.push((
                        "$type".to_owned(),
                        JsonValue::Str(format!("{OPERATION}{variant}")),
                    ));
                }
                let decoded = value_codec(type_id)
                    .map_err(MessageFailure::Codec)?
                    .decode_value(cx, value)
                    .map_err(|cause| MessageFailure::schema(type_id, cause))?;
                let typed = adapter::extract(decoded)
                    .map_err(|cause| MessageFailure::schema(type_id, cause))?;
                let origins = adapter::origins_for(type_id).map_err(|cause| {
                    MessageFailure::Adapter(crate::AdapterInitializationFailure::from_load(cause))
                })?;
                Ok(StreamMessage::Message {
                    variant,
                    value: typed,
                    origins,
                    original_type,
                })
            }
            None => Err(MessageFailure::Structural(failure(
                OPERATION,
                "frame_header",
                "missing_type",
                None,
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cbor(value: &DrislValue<'_>) -> Vec<u8> {
        fn sized_u64(major: u8, value: u64) -> Vec<u8> {
            if value < 24 {
                vec![major | value as u8]
            } else if value <= u8::MAX as u64 {
                vec![major | 24, value as u8]
            } else if value <= u16::MAX as u64 {
                let mut bytes = vec![major | 25];
                bytes.extend_from_slice(&(value as u16).to_be_bytes());
                bytes
            } else if value <= u32::MAX as u64 {
                let mut bytes = vec![major | 26];
                bytes.extend_from_slice(&(value as u32).to_be_bytes());
                bytes
            } else {
                let mut bytes = vec![major | 27];
                bytes.extend_from_slice(&value.to_be_bytes());
                bytes
            }
        }
        fn sized(major: u8, length: usize) -> Vec<u8> {
            sized_u64(major, u64::try_from(length).unwrap())
        }
        match value {
            DrislValue::Null => vec![0xf6],
            DrislValue::Boolean(value) => vec![if *value { 0xf5 } else { 0xf4 }],
            DrislValue::Integer(value) => {
                if *value >= 0 {
                    sized_u64(0x00, u64::try_from(*value).unwrap())
                } else {
                    sized_u64(0x20, u64::try_from(-1 - *value).unwrap())
                }
            }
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
        let descriptor = adapter::type_descriptor(&subscription.message.type_id)
            .unwrap()
            .unwrap();
        assert_eq!(descriptor.wire_tags.len(), messages.len());
        let cx = crate::initialize_lexicon().unwrap();
        for (variant, value) in messages {
            let bytes = frame_bytes(1, Some(variant), &cbor(&value));
            let actual = decode_message(&decode_frame(&bytes).unwrap()).unwrap();
            assert_eq!(
                actual.seq(),
                match variant {
                    "#commit" => Some(1),
                    "#sync" => Some(2),
                    "#identity" => Some(3),
                    "#account" => Some(4),
                    "#info" => None,
                    _ => unreachable!(),
                }
            );
            match &actual {
                StreamMessage::Message {
                    variant: actual_variant,
                    value: typed,
                    origins,
                    original_type,
                } => {
                    assert_eq!(*actual_variant, variant);
                    assert!(!origins.is_empty());
                    assert_eq!(*original_type, None);
                    match (variant, typed) {
                        (
                            "#commit",
                            SubscribeReposMessage::com_atproto_sync_subscribeRepos_commit(commit),
                        ) => {
                            assert_eq!(commit.repo, did);
                            assert_eq!(commit.seq, 1.into());
                            assert_eq!(commit.rev, "3jzfcijpj2z2a");
                        }
                        (
                            "#sync",
                            SubscribeReposMessage::com_atproto_sync_subscribeRepos_sync(sync),
                        ) => {
                            assert_eq!(sync.did, did);
                            assert_eq!(sync.seq, 2.into());
                        }
                        (
                            "#identity",
                            SubscribeReposMessage::com_atproto_sync_subscribeRepos_identity(
                                identity,
                            ),
                        ) => {
                            assert_eq!(identity.did, did);
                            assert_eq!(identity.seq, 3.into());
                        }
                        (
                            "#account",
                            SubscribeReposMessage::com_atproto_sync_subscribeRepos_account(account),
                        ) => {
                            assert_eq!(account.did, did);
                            assert_eq!(account.seq, 4.into());
                            assert!(account.active);
                        }
                        (
                            "#info",
                            SubscribeReposMessage::com_atproto_sync_subscribeRepos_info(info),
                        ) => {
                            assert_eq!(info.name, "OutdatedCursor");
                        }
                        other => panic!("unexpected typed variant: {other:?}"),
                    }
                }
                other => panic!("expected message, got {other:?}"),
            }
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&actual.to_normalized_json(cx).unwrap())
                    .unwrap(),
                json!({
                    "kind": "message",
                    "variant": variant,
                    "value": value.to_at_json(OPERATION).unwrap()
                })
            );
            let bytes = frame_bytes(1, Some(variant), &[0xa0]);
            assert!(matches!(
                decode_message(&decode_frame(&bytes).unwrap()),
                Err(MessageFailure::SchemaFailure { .. })
            ));
        }
        let bounds_payload = cbor(&Map(vec![
            ("max", Integer(i64::MAX as i128)),
            ("min", Integer(i64::MIN as i128)),
            ("name", String("OutdatedCursor")),
        ]));
        let bounds_frame = frame_bytes(1, Some("#info"), &bounds_payload);
        let bounds_message = decode_message(&decode_frame(&bounds_frame).unwrap()).unwrap();
        if let StreamMessage::Message {
            value: SubscribeReposMessage::com_atproto_sync_subscribeRepos_info(ref info),
            ..
        } = bounds_message
        {
            assert!(info.extras.contains(&(
                "max".to_owned(),
                rt::Nullable::Value(JsonValue::Int(rt::Integer::from_i64(i64::MAX))),
            )));
            assert!(info.extras.contains(&(
                "min".to_owned(),
                rt::Nullable::Value(JsonValue::Int(rt::Integer::from_i64(i64::MIN))),
            )));
        } else {
            panic!("expected info variant");
        }
        let bounds_json = bounds_message.to_normalized_json(cx).unwrap();
        let parsed_bounds = necoherence::exact_json::parse_json_text(&bounds_json).unwrap();
        let JsonValue::Obj(ref outer) = parsed_bounds else {
            panic!("normalized output must be an object");
        };
        let Some((_, JsonValue::Obj(ref inner))) = outer.iter().find(|(k, _)| k == "value") else {
            panic!("normalized output must contain value object");
        };
        assert_eq!(
            inner.iter().find(|(k, _)| k == "max").map(|(_, v)| v),
            Some(&JsonValue::Int(rt::Integer::from_i64(i64::MAX)))
        );
        assert_eq!(
            inner.iter().find(|(k, _)| k == "min").map(|(_, v)| v),
            Some(&JsonValue::Int(rt::Integer::from_i64(i64::MIN)))
        );
    }

    #[test]
    fn stream_rejects_non_string_dollar_type_before_rewrite() {
        for bad_type in [
            DrislValue::Integer(42),
            DrislValue::Null,
            DrislValue::Boolean(true),
            DrislValue::List(vec![]),
            DrislValue::Map(vec![]),
        ] {
            let payload = cbor(&DrislValue::Map(vec![
                ("$type", bad_type),
                ("name", DrislValue::String("OutdatedCursor")),
            ]));
            let bytes = frame_bytes(1, Some("#info"), &payload);
            let error = decode_message(&decode_frame(&bytes).unwrap()).unwrap_err();
            match error {
                MessageFailure::SchemaFailure {
                    ref path,
                    ref type_id,
                    ..
                } => {
                    assert_eq!(path, "/$type");
                    assert_eq!(
                        *type_id,
                        crate::initialize_adapter()
                            .unwrap()
                            .subscription(OPERATION)
                            .unwrap()
                            .message
                            .type_id
                    );
                }
                other => panic!("expected schema failure at /$type, got {other:?}"),
            }
            assert_eq!(
                error.to_normalized_json(),
                rt::decode_json(
                    r#"{"kind":"failure","operation":"com.atproto.sync.subscribeRepos","phase":"message","condition":"schema_violation","offset":null,"path":"/$type"}"#
                )
                .unwrap()
            );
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
            serde_json::from_str::<serde_json::Value>(&frame.to_normalized_json()).unwrap(),
            json!({"kind":"frame","op":1,"t":"#info","payload":hex(payload)})
        );
        let cx = crate::initialize_lexicon().unwrap();
        let actual = decode_message(&frame).unwrap();
        match &actual {
            StreamMessage::Message {
                variant,
                value: SubscribeReposMessage::com_atproto_sync_subscribeRepos_info(info),
                original_type,
                ..
            } => {
                assert_eq!(*variant, "#info");
                assert_eq!(info.name, "v");
                assert_eq!(*original_type, None);
            }
            other => panic!("expected info message, got {other:?}"),
        }
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&actual.to_normalized_json(cx).unwrap())
                .unwrap(),
            json!({
                "kind": "message",
                "variant": "#info",
                "value": {"name":"v","x":{"$bytes":"/w"}}
            })
        );
        let tagged_payload = cbor(&DrislValue::Map(vec![
            ("$type", DrislValue::String("custom.original#tag")),
            ("name", DrislValue::String("v")),
        ]));
        let tagged_bytes = frame_bytes(1, Some("#info"), &tagged_payload);
        let tagged_frame = decode_frame(&tagged_bytes).unwrap();
        let tagged_message = decode_message(&tagged_frame).unwrap();
        assert!(matches!(
            &tagged_message,
            StreamMessage::Message {
                variant: "#info",
                original_type: Some(tag),
                ..
            } if tag == "custom.original#tag"
        ));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                &tagged_message.to_normalized_json(cx).unwrap()
            )
            .unwrap(),
            json!({
                "kind": "message",
                "variant": "#info",
                "value": {"$type": "custom.original#tag", "name": "v"}
            })
        );
        for (op, t) in [(2, Some("#commit")), (1, Some("#future")), (0x21, None)] {
            let bytes = frame_bytes(op, t, &[0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0]);
            let frame = decode_frame(&bytes).unwrap();
            assert!(matches!(
                decode_message(&frame).unwrap(),
                StreamMessage::Ignored { op: actual_op, t: actual_t } if actual_op == frame.op && actual_t == t
            ));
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
        assert!(matches!(
            decode_message(&decode_frame(&bytes).unwrap()).unwrap(),
            StreamMessage::Error {
                error: "bad",
                message: None
            }
        ));
        let bytes = frame_bytes(
            0x20,
            None,
            &[
                0xa2, 0x65, b'e', b'r', b'r', b'o', b'r', 0x63, b'b', b'a', b'd', 0x67, b'm', b'e',
                b's', b's', b'a', b'g', b'e', 0x61, b'x',
            ],
        );
        assert!(matches!(
            decode_message(&decode_frame(&bytes).unwrap()).unwrap(),
            StreamMessage::Error {
                error: "bad",
                message: Some("x")
            }
        ));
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
        assert!(matches!(
            decode_message(&decode_frame(&bytes).unwrap()).unwrap(),
            StreamMessage::Ignored {
                op: 1,
                t: Some("#future")
            }
        ));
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
        let cx = crate::initialize_lexicon().unwrap();
        assert_eq!(
            decode_message(&frame)
                .unwrap()
                .to_normalized_json(cx)
                .unwrap(),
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
                ValueCondition::WrongValueKind(necoherence::semantic_types::ExpectedKind::String),
            ),
        ] {
            let bytes = frame_bytes(1, Some("#info"), payload);
            let error = decode_message(&decode_frame(&bytes).unwrap()).unwrap_err();
            assert_eq!(
                error.to_normalized_json(),
                rt::decode_json(
                    r#"{"kind":"failure","operation":"com.atproto.sync.subscribeRepos","phase":"message","condition":"schema_violation","offset":null,"path":"/name"}"#
                )
                .unwrap()
            );
            match error {
                MessageFailure::SchemaFailure {
                    path,
                    type_id,
                    source_evidence,
                    cause:
                        crate::adapter::AdapterRuntimeFailure::Runtime(RuntimeFailure::Validation(
                            necoherence::semantic_validation::ValidationFailure::Value(failure),
                        )),
                } => {
                    assert_eq!(path, "/name");
                    assert_eq!(failure.condition, expected);
                    assert_eq!(
                        *type_id,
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

    #[test]
    fn stream_normalizes_valid_bytes_and_rejects_invalid_bytes() {
        use necoherence::semantic_codegen_runtime::{BytesCodecCondition, BytesCodecFailure};
        use std::error::Error;

        let cx = crate::initialize_lexicon().unwrap();
        let mut padded = JsonValue::Obj(vec![(
            "blocks".to_owned(),
            JsonValue::Obj(vec![(
                "$bytes".to_owned(),
                JsonValue::Str("AQ==".to_owned()),
            )]),
        )]);
        normalize_bytes_wire(&mut padded).unwrap();
        assert_eq!(
            padded,
            JsonValue::Obj(vec![(
                "blocks".to_owned(),
                JsonValue::Obj(vec![("$bytes".to_owned(), JsonValue::Str("AQ".to_owned()))]),
            )])
        );

        for (invalid, expected) in [
            (
                "-_8=",
                BytesCodecCondition::InvalidCharacter {
                    offset: 0,
                    byte: b'-',
                },
            ),
            (
                "AQ=",
                BytesCodecCondition::PaddingCount {
                    expected: 2,
                    found: 1,
                },
            ),
            (
                "AQ===",
                BytesCodecCondition::PaddingCount {
                    expected: 2,
                    found: 3,
                },
            ),
            ("AQ=ID", BytesCodecCondition::PaddingPosition { offset: 2 }),
            ("A", BytesCodecCondition::InvalidLength),
            ("AR", BytesCodecCondition::NonZeroPaddingBits { offset: 1 }),
            (
                "AR==",
                BytesCodecCondition::NonZeroPaddingBits { offset: 1 },
            ),
        ] {
            let bytes_obj = JsonValue::Obj(vec![(
                "$bytes".to_owned(),
                JsonValue::Str(invalid.to_owned()),
            )]);
            let mut wire = JsonValue::Obj(vec![("x".to_owned(), bytes_obj.clone())]);
            let err = normalize_bytes_wire(&mut wire).unwrap_err();
            assert_eq!(err.to_string(), "invalid $bytes");
            match &err {
                crate::adapter::AdapterRuntimeFailure::Bytes {
                    operand_path,
                    source,
                } => {
                    assert_eq!(operand_path, &vec!["x".to_owned(), "$bytes".to_owned()]);
                    assert_eq!(source.condition, expected, "invalid={invalid}");
                }
                other => panic!("expected Bytes failure, got {other:?}"),
            }
            assert_eq!(
                err.source()
                    .and_then(|source| source.downcast_ref::<BytesCodecFailure>())
                    .map(|cause| &cause.condition),
                Some(&expected),
                "invalid={invalid}"
            );

            let msg = StreamMessage::Message {
                variant: "#info",
                value: SubscribeReposMessage::com_atproto_sync_subscribeRepos_info(
                    crate::lexicon::com_atproto_sync_subscribeRepos__defs_main_message_schema__variant_com_atproto_sync_subscribeRepos_info {
                        _type: "com.atproto.sync.subscribeRepos#info".to_owned(),
                        message: None,
                        name: "v".to_owned(),
                        extras: vec![("x".to_owned(), rt::Nullable::Value(bytes_obj.clone()))],
                    },
                ),
                origins: Vec::new(),
                original_type: None,
            };
            let msg_err = msg.to_normalized_json(cx).unwrap_err();
            assert_eq!(msg_err.to_string(), "invalid $bytes");
            match &msg_err {
                crate::adapter::AdapterRuntimeFailure::Bytes { operand_path, .. } => {
                    assert_eq!(operand_path, &vec!["x".to_owned(), "$bytes".to_owned()]);
                }
                other => panic!("expected Bytes failure, got {other:?}"),
            }
            assert_eq!(
                msg_err
                    .source()
                    .and_then(|source| source.downcast_ref::<BytesCodecFailure>())
                    .map(|cause| &cause.condition),
                Some(&expected),
                "invalid={invalid}"
            );

            let nested_msg = StreamMessage::Message {
                variant: "#info",
                value: SubscribeReposMessage::com_atproto_sync_subscribeRepos_info(
                    crate::lexicon::com_atproto_sync_subscribeRepos__defs_main_message_schema__variant_com_atproto_sync_subscribeRepos_info {
                        _type: "com.atproto.sync.subscribeRepos#info".to_owned(),
                        message: None,
                        name: "v".to_owned(),
                        extras: vec![("items".to_owned(), rt::Nullable::Value(JsonValue::Arr(vec![bytes_obj])))],
                    },
                ),
                origins: Vec::new(),
                original_type: None,
            };
            let nested_err = nested_msg.to_normalized_json(cx).unwrap_err();
            match &nested_err {
                crate::adapter::AdapterRuntimeFailure::Bytes { operand_path, .. } => {
                    assert_eq!(
                        operand_path,
                        &vec!["items".to_owned(), "0".to_owned(), "$bytes".to_owned()]
                    );
                }
                other => panic!("expected Bytes failure, got {other:?}"),
            }
            assert_eq!(
                nested_err
                    .source()
                    .and_then(|source| source.downcast_ref::<BytesCodecFailure>())
                    .map(|cause| &cause.condition),
                Some(&expected),
                "invalid={invalid}"
            );
        }
    }
}
