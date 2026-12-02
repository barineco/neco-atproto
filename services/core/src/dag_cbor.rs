use neco_cbor::{decode_dag, encode_dag, CborValue, DecodeError, EncodeError};
use neco_cid::Codec;
use necoherence::exact_json::JsonValue;

use core::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DagCborError {
    Encode(EncodeError),
    Decode(DecodeError),
    UnsupportedNumber,
    Signed64(necoherence::semantic_codegen_runtime::BigInt),
    InvalidCid(neco_atproto_core::CidError),
    CidBridge(neco_atproto_repo::CidBridgeError),
    InvalidBytes(String),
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
            Self::InvalidBytes(reason) => write!(f, "invalid $bytes: {reason}"),
        }
    }
}

impl std::error::Error for DagCborError {}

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
    match value {
        JsonValue::Null => Ok(CborValue::Null),
        JsonValue::Bool(b) => Ok(CborValue::Bool(*b)),
        JsonValue::Num(n) => {
            let signed = i64::try_from(n).map_err(|_| DagCborError::Signed64(n.clone()))?;
            if signed >= 0 {
                Ok(CborValue::Unsigned(signed as u64))
            } else {
                Ok(CborValue::Negative(signed))
            }
        }
        JsonValue::Dec(_) => Err(DagCborError::UnsupportedNumber),
        JsonValue::Str(s) => Ok(CborValue::Text(s.clone())),
        JsonValue::Arr(arr) => {
            let items: Result<Vec<_>, _> = arr.iter().map(json_to_cbor).collect();
            Ok(CborValue::Array(items?))
        }
        JsonValue::Obj(obj) => {
            if obj.len() == 1 {
                match (obj[0].0.as_str(), &obj[0].1) {
                    ("$link", JsonValue::Str(value)) => {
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
                    ("$bytes", JsonValue::Str(value)) => {
                        return Ok(CborValue::Bytes(base64_decode(value)?));
                    }
                    _ => {}
                }
            }
            let entries: Result<Vec<_>, _> = obj
                .iter()
                .map(|(key, entry)| {
                    json_to_cbor(entry).map(|encoded| (CborValue::Text(key.clone()), encoded))
                })
                .collect();
            Ok(CborValue::Map(entries?))
        }
    }
}

fn cbor_to_json(value: &CborValue) -> JsonValue {
    match value {
        CborValue::Null => JsonValue::Null,
        CborValue::Bool(b) => JsonValue::Bool(*b),
        CborValue::Unsigned(u) => JsonValue::Num((*u).into()),
        CborValue::Negative(i) => JsonValue::Num((*i).into()),
        CborValue::Text(s) => JsonValue::Str(s.clone()),
        CborValue::Bytes(b) => {
            let encoded = base64_encode(b);
            JsonValue::Obj(vec![("$bytes".into(), JsonValue::Str(encoded))])
        }
        CborValue::Array(arr) => JsonValue::Arr(arr.iter().map(cbor_to_json).collect()),
        CborValue::Map(entries) => {
            let fields: Vec<(String, JsonValue)> = entries
                .iter()
                .filter_map(|(k, v)| {
                    if let CborValue::Text(key) = k {
                        Some((key.clone(), cbor_to_json(v)))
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
                    cbor_to_json(inner)
                } else {
                    JsonValue::Null
                }
            }
        },
        CborValue::Tag(_, inner) => cbor_to_json(inner),
    }
}

/// 最小限の base64 エンコーダ (標準ライブラリ非依存)。
fn base64_decode(input: &str) -> Result<Vec<u8>, DagCborError> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    if input.is_empty() {
        return Ok(Vec::new());
    }

    let bytes = input.as_bytes();
    let mut end = bytes.len();
    let mut padding = 0usize;
    while padding < 2 && end > 0 && bytes[end - 1] == b'=' {
        end -= 1;
        padding += 1;
    }
    if bytes[..end].contains(&b'=') {
        return Err(DagCborError::InvalidBytes(
            "padding appears before the final group".into(),
        ));
    }

    let body = &bytes[..end];
    if body.len() % 4 == 1 {
        return Err(DagCborError::InvalidBytes(
            "body length modulo 4 equals 1".into(),
        ));
    }
    if padding > 0 && !(body.len() + padding).is_multiple_of(4) {
        return Err(DagCborError::InvalidBytes(
            "padded length is not a multiple of 4".into(),
        ));
    }

    let mut values = Vec::with_capacity(body.len());
    for byte in body {
        let Some(index) = TABLE.iter().position(|item| item == byte) else {
            return Err(DagCborError::InvalidBytes(format!(
                "alphabet character out of range: {}",
                *byte as char
            )));
        };
        values.push(index as u8);
    }

    let expected_padding = match values.len() % 4 {
        0 => 0,
        2 => 2,
        3 => 1,
        _ => {
            return Err(DagCborError::InvalidBytes(
                "body length modulo 4 equals 1".into(),
            ))
        }
    };
    if padding > 0 && padding != expected_padding {
        return Err(DagCborError::InvalidBytes(
            "padding count does not match body length".into(),
        ));
    }

    let mut output = Vec::new();
    let mut index = 0usize;
    while index + 4 <= values.len() {
        let accumulator = (u32::from(values[index]) << 18)
            | (u32::from(values[index + 1]) << 12)
            | (u32::from(values[index + 2]) << 6)
            | u32::from(values[index + 3]);
        output.push((accumulator >> 16) as u8);
        output.push((accumulator >> 8) as u8);
        output.push(accumulator as u8);
        index += 4;
    }

    match values.len() - index {
        0 => Ok(output),
        2 => {
            let accumulator = (u32::from(values[index]) << 6) | u32::from(values[index + 1]);
            if accumulator & 0x0f != 0 {
                return Err(DagCborError::InvalidBytes(
                    "non-zero leftover bits in final group".into(),
                ));
            }
            output.push((accumulator >> 4) as u8);
            Ok(output)
        }
        3 => {
            let accumulator = (u32::from(values[index]) << 12)
                | (u32::from(values[index + 1]) << 6)
                | u32::from(values[index + 2]);
            if accumulator & 0x03 != 0 {
                return Err(DagCborError::InvalidBytes(
                    "non-zero leftover bits in final group".into(),
                ));
            }
            output.push((accumulator >> 10) as u8);
            output.push((accumulator >> 2) as u8);
            Ok(output)
        }
        _ => Err(DagCborError::InvalidBytes(
            "body length modulo 4 equals 1".into(),
        )),
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    let chunks = input.chunks(3);

    for chunk in chunks {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        output.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        output.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);

        if chunk.len() > 1 {
            output.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }

        if chunk.len() > 2 {
            output.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::JsonValueExt;

    #[test]
    fn record_numbers_are_signed_64_integers() {
        use necoherence::semantic_codegen_runtime::BigInt;
        for integer in [i64::MIN, i64::MAX, 9007199254740993] {
            let value = JsonValue::Obj(vec![("number".into(), JsonValue::Num(integer.into()))]);
            let (bytes, cid) = encode_record(&value).unwrap();
            let decoded = decode_record(&bytes).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(encode_record(&decoded).unwrap(), (bytes, cid));
        }
        for number in [
            BigInt::from(i64::MAX) + BigInt::from(1),
            BigInt::from(i64::MIN) - BigInt::from(1),
        ] {
            assert!(matches!(
                encode_record(&JsonValue::Num(number)),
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
            ("count".into(), JsonValue::Num(42.into())),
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
        assert_eq!(decoded.get("count"), Some(&JsonValue::Num(42.into())));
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
        assert_eq!(decode_record(&encoded).unwrap(), bytes);
    }
}
