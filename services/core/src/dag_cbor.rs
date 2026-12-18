use neco_cbor::{decode_dag, encode_dag, CborValue, DecodeError, EncodeError};
use neco_cid::Codec;
use necoherence::exact_json::JsonValue;
use necoherence::semantic_codegen_runtime::{base64_decode, base64_encode, BytesCodecFailure};
use necoherence::semantic_types::{BytesAlphabet, BytesPolicy, ProfileRef};

use core::fmt;

pub fn atproto_bytes_policy() -> BytesPolicy {
    BytesPolicy {
        reference: ProfileRef {
            identity: "atproto-data-model".to_owned(),
            revision: "1".to_owned(),
            content_digest: "fd9932c6520dec75975131d25ad0d5624c4f8979e035ee15eee9381008c95af2"
                .to_owned(),
        },
        padding_optional: true,
        alphabet: BytesAlphabet::Standard,
        strict_pad_bits: true,
        wrapper: Some("binary".to_owned()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DagCborError {
    Encode(EncodeError),
    Decode(DecodeError),
    UnsupportedNumber,
    Signed64(necoherence::Integer),
    InvalidCid(neco_atproto_core::CidError),
    CidBridge(neco_atproto_repo::CidBridgeError),
    InvalidBytes {
        operand_path: Vec<String>,
        source: BytesCodecFailure,
    },
    InvalidBytesObject {
        operand_path: Vec<String>,
    },
}

impl fmt::Display for DagCborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encode(e) => write!(f, "DAG-CBOR encode failed: {e}"),
            Self::Decode(e) => write!(f, "DAG-CBOR decode failed: {e}"),
            Self::UnsupportedNumber => f.write_str("unsupported JSON number (not integer)"),
            Self::Signed64(value) => write!(f, "integer outside signed-64 range: {value}"),
            Self::InvalidCid(e) => write!(f, "invalid CID: {e:?}"),
            Self::CidBridge(e) => write!(f, "CID bridge error: {e}"),
            Self::InvalidBytes { .. } | Self::InvalidBytesObject { .. } => {
                f.write_str("invalid $bytes")
            }
        }
    }
}

impl std::error::Error for DagCborError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidBytes { source, .. } => Some(source),
            Self::Encode(_)
            | Self::Decode(_)
            | Self::UnsupportedNumber
            | Self::Signed64(_)
            | Self::InvalidCid(_)
            | Self::CidBridge(_)
            | Self::InvalidBytesObject { .. } => None,
        }
    }
}

/// JsonValue を DAG-CBOR バイト列にエンコードし、CID を計算する。
pub fn encode_record(value: &JsonValue) -> Result<(Vec<u8>, neco_atproto_core::Cid), DagCborError> {
    let cbor = json_to_cbor(value)?;
    let bytes = encode_dag(&cbor).map_err(DagCborError::Encode)?;
    let binary_cid = neco_atproto_repo::cid_bridge::compute_cid(Codec::DagCbor, &bytes)
        .map_err(DagCborError::CidBridge)?;
    let cid =
        neco_atproto_repo::binary_cid_to_core(&binary_cid).map_err(DagCborError::CidBridge)?;
    Ok((bytes, cid))
}

/// DAG-CBOR バイト列を JsonValue にデコードする。
pub fn decode_record(bytes: &[u8]) -> Result<JsonValue, DagCborError> {
    let cbor = decode_dag(bytes).map_err(DagCborError::Decode)?;
    Ok(cbor_to_json(&cbor))
}

fn json_to_cbor(value: &JsonValue) -> Result<CborValue, DagCborError> {
    let policy = atproto_bytes_policy();
    let mut path = Vec::new();
    json_to_cbor_with_path(&policy, value, &mut path)
}

fn json_to_cbor_with_path(
    policy: &BytesPolicy,
    value: &JsonValue,
    path: &mut Vec<String>,
) -> Result<CborValue, DagCborError> {
    match value {
        JsonValue::Null => Ok(CborValue::Null),
        JsonValue::Bool(b) => Ok(CborValue::Bool(*b)),
        JsonValue::Int(n) => {
            let signed = n
                .to_string()
                .parse::<i64>()
                .map_err(|_err| DagCborError::Signed64(n.clone()))?;
            if signed >= 0 {
                Ok(CborValue::Unsigned(signed as u64))
            } else {
                Ok(CborValue::Negative(signed))
            }
        }
        JsonValue::Dec(_) => Err(DagCborError::UnsupportedNumber),
        JsonValue::Str(s) => Ok(CborValue::Text(s.clone())),
        JsonValue::Arr(arr) => {
            let mut items = Vec::with_capacity(arr.len());
            for (index, item) in arr.iter().enumerate() {
                path.push(index.to_string());
                let encoded = json_to_cbor_with_path(policy, item, path)?;
                path.pop();
                items.push(encoded);
            }
            Ok(CborValue::Array(items))
        }
        JsonValue::Obj(obj) => {
            if let [(key, val)] = obj.as_slice() {
                if key == "$link" {
                    if let JsonValue::Str(value) = val {
                        let cid =
                            neco_atproto_core::Cid::new(value).map_err(DagCborError::InvalidCid)?;
                        let binary = neco_atproto_repo::core_cid_to_binary(&cid)
                            .map_err(DagCborError::CidBridge)?;
                        let cid_bytes = binary.to_bytes();
                        let mut payload = Vec::with_capacity(cid_bytes.len() + 1);
                        payload.push(0x00);
                        payload.extend_from_slice(&cid_bytes);
                        return Ok(CborValue::Tag(42, Box::new(CborValue::Bytes(payload))));
                    }
                }
            }
            if obj.iter().any(|(key, _)| key == "$bytes") {
                let mut operand_path = path.clone();
                operand_path.push("$bytes".to_owned());
                if let [(_, JsonValue::Str(encoded))] = obj.as_slice() {
                    let bytes = base64_decode(policy, encoded).map_err(|source| {
                        DagCborError::InvalidBytes {
                            operand_path,
                            source,
                        }
                    })?;
                    return Ok(CborValue::Bytes(bytes));
                }
                return Err(DagCborError::InvalidBytesObject { operand_path });
            }
            let mut entries = Vec::with_capacity(obj.len());
            for (key, entry) in obj {
                path.push(key.clone());
                let encoded = json_to_cbor_with_path(policy, entry, path)?;
                path.pop();
                entries.push((CborValue::Text(key.clone()), encoded));
            }
            Ok(CborValue::Map(entries))
        }
    }
}

fn cbor_to_json(value: &CborValue) -> JsonValue {
    let policy = atproto_bytes_policy();
    cbor_to_json_with_policy(&policy, value)
}

fn cbor_to_json_with_policy(policy: &BytesPolicy, value: &CborValue) -> JsonValue {
    match value {
        CborValue::Null => JsonValue::Null,
        CborValue::Bool(b) => JsonValue::Bool(*b),
        CborValue::Unsigned(u) => JsonValue::Int((*u).into()),
        CborValue::Negative(i) => JsonValue::Int((*i).into()),
        CborValue::Text(s) => JsonValue::Str(s.clone()),
        CborValue::Bytes(b) => {
            let encoded = base64_encode(policy, b);
            JsonValue::Obj(vec![("$bytes".into(), JsonValue::Str(encoded))])
        }
        CborValue::Array(arr) => JsonValue::Arr(
            arr.iter()
                .map(|item| cbor_to_json_with_policy(policy, item))
                .collect(),
        ),
        CborValue::Map(entries) => {
            let fields: Vec<(String, JsonValue)> = entries
                .iter()
                .filter_map(|(k, v)| {
                    if let CborValue::Text(key) = k {
                        Some((key.clone(), cbor_to_json_with_policy(policy, v)))
                    } else {
                        None
                    }
                })
                .collect();
            JsonValue::Obj(fields)
        }
        CborValue::Tag(42, _) => match neco_atproto_repo::decode_cid_tag(value) {
            Ok(cid) => JsonValue::Obj(vec![(
                "$link".into(),
                JsonValue::Str(cid.as_str().to_owned()),
            )]),
            Err(_) => {
                if let CborValue::Tag(42, inner) = value {
                    cbor_to_json_with_policy(policy, inner)
                } else {
                    JsonValue::Null
                }
            }
        },
        CborValue::Tag(_, inner) => cbor_to_json_with_policy(policy, inner),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::JsonValueExt;

    #[test]
    fn record_numbers_are_signed_64_integers() {
        use necoherence::Integer;
        for integer in [i64::MIN, i64::MAX, 9007199254740993] {
            let value = JsonValue::Obj(vec![("number".into(), JsonValue::Int(integer.into()))]);
            let (bytes, cid) = encode_record(&value).unwrap();
            let decoded = decode_record(&bytes).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(encode_record(&decoded).unwrap(), (bytes, cid));
        }
        for number in [
            "9223372036854775808".parse::<Integer>().unwrap(),
            "-9223372036854775809".parse::<Integer>().unwrap(),
        ] {
            assert!(matches!(
                encode_record(&JsonValue::Int(number)),
                Err(DagCborError::Signed64(_))
            ));
        }
        for decimal in ["1.5", "9007199254740993.0", "9.007199254740993e15"] {
            assert!(matches!(
                encode_record(&JsonValue::Dec(decimal.into())),
                Err(DagCborError::UnsupportedNumber)
            ));
        }
    }

    #[test]
    fn roundtrip_json_to_dag_cbor() {
        let json = JsonValue::Obj(vec![
            ("text".into(), JsonValue::Str("hello".into())),
            ("count".into(), JsonValue::Int(42.into())),
            ("active".into(), JsonValue::Bool(true)),
            (
                "tags".into(),
                JsonValue::Arr(vec![JsonValue::Str("a".into()), JsonValue::Str("b".into())]),
            ),
        ]);

        let (bytes, cid) = encode_record(&json).unwrap();
        assert!(!bytes.is_empty());
        assert!(cid.as_str().starts_with('b'));

        let decoded = decode_record(&bytes).unwrap();
        assert_eq!(decoded.get("text"), Some(&JsonValue::Str("hello".into())));
        assert_eq!(decoded.get("count"), Some(&JsonValue::Int(42.into())));
        assert_eq!(decoded.get("active"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            decoded.get("tags"),
            Some(&JsonValue::Arr(vec![
                JsonValue::Str("a".into()),
                JsonValue::Str("b".into()),
            ]))
        );
    }

    #[test]
    fn encode_null_value() {
        let json = JsonValue::Null;
        let (bytes, _) = encode_record(&json).unwrap();
        let decoded = decode_record(&bytes).unwrap();
        assert!(decoded.is_null());
    }

    #[test]
    fn sole_link_encodes_as_tag42_and_roundtrips() {
        let (_, cid) = encode_record(&JsonValue::Obj(vec![])).unwrap();
        let link = JsonValue::Obj(vec![(
            "$link".into(),
            JsonValue::Str(cid.as_str().to_owned()),
        )]);

        let (bytes, _) = encode_record(&link).unwrap();
        let cbor = decode_dag(&bytes).unwrap();
        assert!(matches!(cbor, CborValue::Tag(42, _)));
        assert_eq!(decode_record(&bytes).unwrap(), link);
    }

    #[test]
    fn sole_bytes_encodes_as_bytes_and_roundtrips() {
        let bytes = JsonValue::Obj(vec![("$bytes".into(), JsonValue::Str("AQI=".into()))]);

        let (encoded, _) = encode_record(&bytes).unwrap();
        let cbor = decode_dag(&encoded).unwrap();
        assert_eq!(cbor, CborValue::Bytes(vec![1, 2]));
        assert_eq!(
            decode_record(&encoded).unwrap(),
            JsonValue::Obj(vec![("$bytes".into(), JsonValue::Str("AQI".into()))])
        );
    }

    #[test]
    fn bytes_codec_preserves_provenance_and_rejects_invalid_forms() {
        use necoherence::semantic_codegen_runtime::BytesCodecCondition;
        use std::error::Error;

        let nested = JsonValue::Obj(vec![(
            "record".into(),
            JsonValue::Obj(vec![(
                "embed".into(),
                JsonValue::Obj(vec![("$bytes".into(), JsonValue::Str("-_8=".into()))]),
            )]),
        )]);
        let err = encode_record(&nested).unwrap_err();
        assert_eq!(err.to_string(), "invalid $bytes");
        match &err {
            DagCborError::InvalidBytes {
                operand_path,
                source,
            } => {
                assert_eq!(operand_path, &vec!["record", "embed", "$bytes"]);
                assert_eq!(
                    source.condition,
                    BytesCodecCondition::InvalidCharacter {
                        offset: 0,
                        byte: b'-',
                    }
                );
            }
            other => panic!("unexpected error: {other:?}"),
        }
        let source = err.source().expect("source must be present");
        assert!(source.downcast_ref::<BytesCodecFailure>().is_some());

        for (input, expected) in [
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
            ("AQIDB", BytesCodecCondition::InvalidLength),
            (
                "=",
                BytesCodecCondition::PaddingCount {
                    expected: 0,
                    found: 1,
                },
            ),
            (
                "==",
                BytesCodecCondition::PaddingCount {
                    expected: 0,
                    found: 2,
                },
            ),
            ("AR", BytesCodecCondition::NonZeroPaddingBits { offset: 1 }),
            (
                "AR==",
                BytesCodecCondition::NonZeroPaddingBits { offset: 1 },
            ),
        ] {
            let doc = JsonValue::Obj(vec![(
                "items".into(),
                JsonValue::Arr(vec![JsonValue::Obj(vec![(
                    "$bytes".into(),
                    JsonValue::Str(input.into()),
                )])]),
            )]);
            let err = encode_record(&doc).unwrap_err();
            assert_eq!(err.to_string(), "invalid $bytes");
            match err {
                DagCborError::InvalidBytes {
                    operand_path,
                    source,
                } => {
                    assert_eq!(operand_path, vec!["items", "0", "$bytes"]);
                    assert_eq!(source.condition, expected, "input={input}");
                }
                other => panic!("unexpected error for {input}: {other:?}"),
            }
        }

        for accepted in ["AQ", "AQ=="] {
            let doc = JsonValue::Obj(vec![("$bytes".into(), JsonValue::Str(accepted.into()))]);
            let (encoded, _) = encode_record(&doc).unwrap();
            assert_eq!(decode_dag(&encoded).unwrap(), CborValue::Bytes(vec![0x01]));
            assert_eq!(
                decode_record(&encoded).unwrap(),
                JsonValue::Obj(vec![("$bytes".into(), JsonValue::Str("AQ".into()))])
            );
        }

        let multi_key = JsonValue::Obj(vec![
            ("$bytes".into(), JsonValue::Str("AQ".into())),
            ("x".into(), JsonValue::Int(1.into())),
        ]);
        let multi_err = encode_record(&multi_key).unwrap_err();
        assert_eq!(multi_err.to_string(), "invalid $bytes");
        assert!(matches!(
            multi_err,
            DagCborError::InvalidBytesObject { operand_path } if operand_path == vec!["$bytes"]
        ));
    }
}
