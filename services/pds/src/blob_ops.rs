//! Blob operations for `PdsCore`.

use crate::core::{compute_blob_cid, PdsCore};
use neco_atproto_core::Cid;
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::context::{PdsContextError, UploadBlobOutput};
use neco_atproto_server_core::dag_cbor::atproto_bytes_policy;
use neco_atproto_server_core::json::JsonValueExt;
use necoherence::exact_json::JsonValue;
use necoherence::semantic_codegen_runtime::{base64_decode, base64_encode};

pub(crate) fn upload_blob_typed(
    core: &mut PdsCore,
    data: &[u8],
    mime: &str,
) -> Result<UploadBlobOutput, PdsContextError> {
    let cid = compute_blob_cid(data)
        .map_err(crate::content_hash::internal("blob CID computation failed"))?;
    core.store
        .put_blob_with_mime(cid.as_str(), data, mime)
        .map_err(|e| {
            PdsContextError::Internal(
                ServerFailure::new("upload_blob_typed", "blob persistence failed").with_source(e),
            )
        })?;
    Ok(UploadBlobOutput {
        cid,
        size: data.len(),
        mime: mime.to_owned(),
    })
}

pub(crate) fn get_blob_typed(core: &PdsCore, cid: &Cid) -> Result<Vec<u8>, PdsContextError> {
    core.store
        .get_blob(cid.as_str())
        .map_err(|e| {
            PdsContextError::Internal(
                ServerFailure::new("get_blob_typed", "blob loading failed").with_source(e),
            )
        })?
        .ok_or(PdsContextError::NotFound)
}

fn extract_blob_bytes(input: &JsonValue) -> Result<Vec<u8>, PdsContextError> {
    let blob_val = input.get("blob").ok_or_else(|| {
        PdsContextError::InvalidRequest(ServerFailure::new("extract_blob_bytes", "blob required"))
    })?;
    decode_bytes_object(blob_val)
}

fn decode_bytes_object(value: &JsonValue) -> Result<Vec<u8>, PdsContextError> {
    let encoded = match value {
        JsonValue::Obj(members) => match members.as_slice() {
            [(key, JsonValue::Str(encoded))] if key == "$bytes" => encoded,
            _ => {
                return Err(PdsContextError::InvalidRequest(
                    ServerFailure::new("decode_bytes_object", "blob must be bytes")
                        .with_operand_path(["blob", "$bytes"]),
                ))
            }
        },
        _ => {
            return Err(PdsContextError::InvalidRequest(
                ServerFailure::new("decode_bytes_object", "blob must be bytes")
                    .with_operand_path(["blob", "$bytes"]),
            ))
        }
    };
    let policy = atproto_bytes_policy();
    base64_decode(&policy, encoded).map_err(|cause| {
        PdsContextError::InvalidRequest(
            ServerFailure::new("decode_bytes_object", "blob must be bytes")
                .with_operand_path(["blob", "$bytes"])
                .with_source(cause),
        )
    })
}

fn extract_cid_from_input(input: &JsonValue) -> Result<Cid, PdsContextError> {
    input
        .get("cid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            PdsContextError::InvalidRequest(ServerFailure::new(
                "extract_cid_from_input",
                "cid required",
            ))
        })
        .and_then(|cid_str| {
            Cid::new(cid_str).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("extract_cid_from_input", "invalid cid")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })
        })
}

fn build_blob_response(bytes: Vec<u8>) -> JsonValue {
    let policy = atproto_bytes_policy();
    JsonValue::Obj(vec![(
        "blob".into(),
        JsonValue::Obj(vec![(
            "$bytes".into(),
            JsonValue::Str(base64_encode(&policy, &bytes)),
        )]),
    )])
}

fn build_blob_ref(upload_out: UploadBlobOutput) -> JsonValue {
    JsonValue::Obj(vec![(
        "blob".into(),
        JsonValue::Obj(vec![
            ("$type".into(), JsonValue::Str("blob".into())),
            (
                "ref".into(),
                JsonValue::Obj(vec![(
                    "$link".into(),
                    JsonValue::Str(upload_out.cid.as_str().to_owned()),
                )]),
            ),
            ("mimeType".into(), JsonValue::Str(upload_out.mime)),
            ("size".into(), JsonValue::Int((upload_out.size).into())),
        ]),
    )])
}

pub(crate) fn upload_blob(
    core: &mut PdsCore,
    input: JsonValue,
) -> Result<JsonValue, PdsContextError> {
    let media_type = input
        .get("mimeType")
        .and_then(JsonValue::as_str)
        .unwrap_or("application/octet-stream");
    extract_blob_bytes(&input)
        .and_then(|blob_bytes| upload_blob_typed(core, &blob_bytes, media_type))
        .map(build_blob_ref)
}

pub(crate) fn get_blob(core: &PdsCore, input: &JsonValue) -> Result<JsonValue, PdsContextError> {
    extract_cid_from_input(input)
        .and_then(|cid| get_blob_typed(core, &cid))
        .map(build_blob_response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_blob_bytes_rejects_strings_and_accepts_wrapped_dollar_bytes() {
        use necoherence::semantic_codegen_runtime::{BytesCodecCondition, BytesCodecFailure};
        use std::error::Error;

        let policy = atproto_bytes_policy();
        let encoded = base64_encode(&policy, b"blob-bytes");

        assert!(matches!(
            extract_blob_bytes(&JsonValue::Str(encoded.clone())),
            Err(PdsContextError::InvalidRequest(failure)) if failure.condition() == "blob required"
        ));

        let wrapped_string = JsonValue::Obj(vec![("blob".to_owned(), JsonValue::Str(encoded))]);
        assert!(matches!(
            extract_blob_bytes(&wrapped_string),
            Err(PdsContextError::InvalidRequest(failure))
                if failure.condition() == "blob must be bytes"
                    && failure.operand_path() == ["blob", "$bytes"]
        ));

        let top_level_dollar_bytes =
            JsonValue::Obj(vec![("$bytes".to_owned(), JsonValue::Str("AQ".to_owned()))]);
        assert!(matches!(
            extract_blob_bytes(&top_level_dollar_bytes),
            Err(PdsContextError::InvalidRequest(failure)) if failure.condition() == "blob required"
        ));

        let multi_key = JsonValue::Obj(vec![(
            "blob".to_owned(),
            JsonValue::Obj(vec![
                ("$bytes".to_owned(), JsonValue::Str("AQ".to_owned())),
                ("x".to_owned(), JsonValue::Int(1.into())),
            ]),
        )]);
        assert!(matches!(
            extract_blob_bytes(&multi_key),
            Err(PdsContextError::InvalidRequest(failure))
                if failure.condition() == "blob must be bytes"
                    && failure.operand_path() == ["blob", "$bytes"]
        ));

        let invalid_url_safe = JsonValue::Obj(vec![(
            "blob".to_owned(),
            JsonValue::Obj(vec![(
                "$bytes".to_owned(),
                JsonValue::Str("-_8=".to_owned()),
            )]),
        )]);
        match extract_blob_bytes(&invalid_url_safe) {
            Err(PdsContextError::InvalidRequest(failure)) => {
                assert_eq!(failure.operand_path(), ["blob", "$bytes"]);
                let source = failure
                    .source()
                    .and_then(|err| err.downcast_ref::<BytesCodecFailure>())
                    .expect("BytesCodecFailure source");
                assert_eq!(
                    source.condition,
                    BytesCodecCondition::InvalidCharacter {
                        offset: 0,
                        byte: b'-',
                    }
                );
            }
            other => panic!("unexpected result: {other:?}"),
        }

        let invalid_pad_bits = JsonValue::Obj(vec![(
            "blob".to_owned(),
            JsonValue::Obj(vec![("$bytes".to_owned(), JsonValue::Str("AR".to_owned()))]),
        )]);
        match extract_blob_bytes(&invalid_pad_bits) {
            Err(PdsContextError::InvalidRequest(failure)) => {
                assert_eq!(failure.operand_path(), ["blob", "$bytes"]);
                let source = failure
                    .source()
                    .and_then(|err| err.downcast_ref::<BytesCodecFailure>())
                    .expect("BytesCodecFailure source");
                assert_eq!(
                    source.condition,
                    BytesCodecCondition::NonZeroPaddingBits { offset: 1 }
                );
            }
            other => panic!("unexpected result: {other:?}"),
        }

        let wrapped_bytes = JsonValue::Obj(vec![(
            "blob".to_owned(),
            JsonValue::Obj(vec![(
                "$bytes".to_owned(),
                JsonValue::Str(base64_encode(&policy, b"typed-bytes")),
            )]),
        )]);
        assert_eq!(
            extract_blob_bytes(&wrapped_bytes).unwrap(),
            b"typed-bytes".to_vec()
        );

        for padded in ["AQ", "AQ=="] {
            let input = JsonValue::Obj(vec![(
                "blob".to_owned(),
                JsonValue::Obj(vec![(
                    "$bytes".to_owned(),
                    JsonValue::Str(padded.to_owned()),
                )]),
            )]);
            assert_eq!(extract_blob_bytes(&input).unwrap(), vec![0x01]);
        }
    }

    #[test]
    fn extract_cid_from_input_reads_query_cid() {
        let cid = compute_blob_cid(b"stored blob").expect("blob CID");
        let input = JsonValue::Obj(vec![(
            "cid".to_owned(),
            JsonValue::Str(cid.as_str().to_owned()),
        )]);

        assert_eq!(extract_cid_from_input(&input).unwrap(), cid);
    }

    #[test]
    fn build_blob_response_places_bytes_under_blob_field() {
        let policy = atproto_bytes_policy();
        assert_eq!(
            build_blob_response(vec![0xfb, 0xff, 0xff]),
            JsonValue::Obj(vec![(
                "blob".to_owned(),
                JsonValue::Obj(vec![(
                    "$bytes".to_owned(),
                    JsonValue::Str(base64_encode(&policy, &[0xfb, 0xff, 0xff])),
                )]),
            )])
        );
    }
}
