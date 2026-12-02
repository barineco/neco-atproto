//! Blob operations for `PdsCore`.

use crate::core::{compute_blob_cid, PdsCore};
use neco_atproto_core::Cid;
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::context::{PdsContextError, UploadBlobOutput};
use neco_atproto_server_core::json::JsonValueExt;
use neco_base64::{decode_url, encode_url};
use necoherence::exact_json::JsonValue;

pub(crate) fn upload_blob_typed(
    core: &mut PdsCore,
    data: &[u8],
    mime: &str,
) -> Result<UploadBlobOutput, PdsContextError> {
    let cid = compute_blob_cid(data)
        .map_err(crate::content_hash::internal("blob CID computation failed"))?;
    core.store.put_blob(cid.as_str(), data).map_err(|e| {
        PdsContextError::Internal(ServerFailure::new("blob persistence failed").with_source(e))
    })?;
    core.blobs.insert(cid.as_str().to_owned(), data.to_vec());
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
            PdsContextError::Internal(ServerFailure::new("blob loading failed").with_source(e))
        })?
        .or_else(|| core.blobs.get(cid.as_str()).cloned())
        .ok_or(PdsContextError::NotFound)
}

fn extract_blob_bytes(input: &JsonValue) -> Result<Vec<u8>, PdsContextError> {
    match input {
        JsonValue::Str(encoded) => decode_url(encoded).map_err(|cause| {
            PdsContextError::InvalidRequest(
                ServerFailure::new("blob must be bytes").with_source(cause),
            )
        }),
        JsonValue::Obj(_) => {
            let blob_val = input.get("blob").ok_or_else(|| {
                PdsContextError::InvalidRequest(ServerFailure::new("blob required"))
            })?;
            match blob_val {
                JsonValue::Str(encoded) => decode_url(encoded).map_err(|cause| {
                    PdsContextError::InvalidRequest(
                        ServerFailure::new("blob must be bytes").with_source(cause),
                    )
                }),
                other => decode_bytes_object(other),
            }
        }
        _ => decode_bytes_object(input),
    }
}

fn decode_bytes_object(value: &JsonValue) -> Result<Vec<u8>, PdsContextError> {
    value
        .get("$bytes")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| PdsContextError::InvalidRequest(ServerFailure::new("blob must be bytes")))
        .and_then(|encoded| {
            decode_url(encoded).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("blob must be bytes").with_source(cause),
                )
            })
        })
}

fn extract_cid_from_input(input: &JsonValue) -> Result<Cid, PdsContextError> {
    input
        .get("cid")
        .and_then(|v| v.as_str())
        .ok_or_else(|| PdsContextError::InvalidRequest(ServerFailure::new("cid required")))
        .and_then(|cid_str| {
            Cid::new(cid_str).map_err(|cause| {
                PdsContextError::InvalidRequest(
                    ServerFailure::new("invalid cid")
                        .with_subject(cause.input())
                        .with_source(cause),
                )
            })
        })
}

fn build_blob_response(bytes: Vec<u8>) -> JsonValue {
    JsonValue::Obj(vec![(
        "blob".into(),
        JsonValue::Obj(vec![("$bytes".into(), JsonValue::Str(encode_url(&bytes)))]),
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
            ("size".into(), JsonValue::Num((upload_out.size).into())),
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
    fn extract_blob_bytes_accepts_encoded_string_and_wrapped_blob() {
        let encoded = neco_base64::encode_url(b"blob-bytes");

        assert_eq!(
            extract_blob_bytes(&JsonValue::Str(encoded.clone())).unwrap(),
            b"blob-bytes".to_vec()
        );

        let wrapped_string = JsonValue::Obj(vec![("blob".to_owned(), JsonValue::Str(encoded))]);
        assert_eq!(
            extract_blob_bytes(&wrapped_string).unwrap(),
            b"blob-bytes".to_vec()
        );

        let wrapped_bytes = JsonValue::Obj(vec![(
            "blob".to_owned(),
            JsonValue::Obj(vec![(
                "$bytes".to_owned(),
                JsonValue::Str(neco_base64::encode_url(b"typed-bytes")),
            )]),
        )]);
        assert_eq!(
            extract_blob_bytes(&wrapped_bytes).unwrap(),
            b"typed-bytes".to_vec()
        );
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
        assert_eq!(
            build_blob_response(vec![1, 2, 3]),
            JsonValue::Obj(vec![(
                "blob".to_owned(),
                JsonValue::Obj(vec![(
                    "$bytes".to_owned(),
                    JsonValue::Str(neco_base64::encode_url(&[1, 2, 3])),
                )]),
            )])
        );
    }
}
