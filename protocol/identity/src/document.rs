use crate::did_key::parse_did_key;
use crate::failure::{IdentityFailure, IdentityFailureKind, Witness};
use crate::types::{DidDocument, SourceKind};
use neco_atproto_core::{Did, Handle};
use necoherence::exact_json::{parse_json_text, JsonValue};

fn json_field<'a>(value: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    match value {
        JsonValue::Obj(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn json_str(value: &JsonValue) -> Option<&str> {
    match value {
        JsonValue::Str(text) => Some(text.as_str()),
        _ => None,
    }
}

pub fn decode_did_document(
    expected_did: &Did,
    raw: &[u8],
    origin: &str,
    source: SourceKind,
) -> Result<DidDocument, IdentityFailure> {
    let fail = |locator, condition| {
        IdentityFailure::new(
            IdentityFailureKind::MalformedResponse,
            "decode_did_document",
            origin,
            locator,
            condition,
        )
        .with_raw(raw.to_vec())
    };
    let text =
        std::str::from_utf8(raw).map_err(|e| fail("document", "malformed JSON").with_source(e))?;
    let value =
        parse_json_text(text).map_err(|e| fail("document", "malformed JSON").with_source(e))?;
    if !matches!(value, JsonValue::Obj(_)) {
        return Err(fail("document", "document must be an object"));
    }
    let id = json_field(&value, "id")
        .and_then(json_str)
        .ok_or_else(|| fail("id", "document DID missing"))?;
    let id = Did::new(id).map_err(|e| fail("id", "invalid DID syntax").with_source(e))?;
    if &id != expected_did {
        return Err(
            fail("id", "document DID differs from requested DID").with_witness(Witness::Did(id))
        );
    }
    let claimed_handle = match json_field(&value, "alsoKnownAs") {
        None => None,
        Some(JsonValue::Arr(values)) => values
            .iter()
            .filter_map(json_str)
            .filter_map(|v| v.strip_prefix("at://"))
            .find_map(|v| Handle::new(v).ok()),
        _ => return Err(fail("alsoKnownAs", "claim list must be an array")),
    };
    let matches_id = |value: Option<&JsonValue>, fragment: &str| {
        value.and_then(json_str).is_some_and(|v| {
            v == format!("#{fragment}") || v == format!("{}#{fragment}", id.as_str())
        })
    };
    let pds_endpoint = match json_field(&value, "service") {
        None => Ok(None),
        Some(JsonValue::Arr(services)) => {
            let selected = services.iter().enumerate().find(|(_, service)| {
                matches_id(json_field(service, "id"), "atproto_pds")
                    && json_field(service, "type").and_then(json_str)
                        == Some("AtprotoPersonalDataServer")
            });
            match selected {
                None => Ok(None),
                Some((index, service)) => {
                    let locator = format!("service[{index}].serviceEndpoint");
                    let endpoint = json_field(service, "serviceEndpoint").and_then(json_str);
                    match endpoint.map(url::Url::parse) {
                        Some(Ok(url))
                            if matches!(url.scheme(), "http" | "https")
                                && url.host_str().is_some()
                                && url.username().is_empty()
                                && url.password().is_none()
                                && url.path() == "/"
                                && url.query().is_none()
                                && url.fragment().is_none() =>
                        {
                            Ok(Some(url.origin().ascii_serialization()))
                        }
                        Some(Err(err)) => Err(IdentityFailure::new(
                            IdentityFailureKind::Projection,
                            "project_pds",
                            origin,
                            locator,
                            "selected PDS endpoint must be an origin-only HTTP URL",
                        )
                        .with_raw(raw.to_vec())
                        .with_source(err)),
                        _ => Err(IdentityFailure::new(
                            IdentityFailureKind::Projection,
                            "project_pds",
                            origin,
                            locator,
                            "selected PDS endpoint must be an origin-only HTTP URL",
                        )
                        .with_raw(raw.to_vec())),
                    }
                }
            }
        }
        _ => Err(IdentityFailure::new(
            IdentityFailureKind::Projection,
            "project_pds",
            origin,
            "service",
            "service must be an array",
        )
        .with_raw(raw.to_vec())),
    };
    let signing_key = match json_field(&value, "verificationMethod") {
        None => Ok(None),
        Some(JsonValue::Arr(methods)) => {
            let mut selected = None;
            let mut first_error = None;
            for (index, method) in methods.iter().enumerate() {
                if !(matches_id(json_field(method, "id"), "atproto")
                    && json_field(method, "type").and_then(json_str) == Some("Multikey")
                    && json_field(method, "controller").and_then(json_str) == Some(id.as_str()))
                {
                    continue;
                }
                let attempt = match json_field(method, "publicKeyMultibase").and_then(json_str) {
                    Some(multibase) => parse_did_key(&format!("did:key:{multibase}")),
                    None => Err(IdentityFailure::new(
                        IdentityFailureKind::InvalidSyntax,
                        "decode_signing_key",
                        origin,
                        format!("verificationMethod[{index}].publicKeyMultibase"),
                        "publicKeyMultibase must be a string",
                    )
                    .with_raw(raw.to_vec())),
                };
                match attempt {
                    Ok(key) => {
                        selected = Some(key);
                        break;
                    }
                    Err(err) => {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                    }
                }
            }
            match (selected, first_error) {
                (Some(key), _) => Ok(Some(key)),
                (None, Some(err)) => Err(err),
                (None, None) => Ok(None),
            }
        }
        _ => {
            return Err(fail(
                "verificationMethod",
                "verification methods must be an array",
            ))
        }
    };
    Ok(DidDocument {
        id,
        raw: value,
        origin: origin.to_owned(),
        source,
        claimed_handle,
        pds_endpoint,
        signing_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn signing_key_distinguishes_missing_other_and_unparseable() {
        let did = Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap();
        let valid_multibase = "zQ3shP5TBe1sQfSttXty15FAEHV1DZgcxRZNxvEWnPfLFwLxJ";

        let missing_doc = decode_did_document(
            &did,
            &serde_json::to_vec(&json!({ "id": did.as_str() })).unwrap(),
            "missing",
            SourceKind::Fixture,
        )
        .unwrap();
        assert_eq!(missing_doc.signing_key().unwrap(), None);

        let other_only_doc = decode_did_document(
            &did,
            &serde_json::to_vec(&json!({
                "id": did.as_str(),
                "verificationMethod": [
                    {
                        "id": "#other",
                        "type": "Multikey",
                        "controller": did.as_str(),
                        "publicKeyMultibase": valid_multibase
                    },
                    {
                        "id": "#atproto",
                        "type": "Multikey",
                        "controller": "did:web:other.example",
                        "publicKeyMultibase": valid_multibase
                    }
                ]
            }))
            .unwrap(),
            "other-only",
            SourceKind::Fixture,
        )
        .unwrap();
        assert_eq!(other_only_doc.signing_key().unwrap(), None);

        let unparseable_doc = decode_did_document(
            &did,
            &serde_json::to_vec(&json!({
                "id": did.as_str(),
                "verificationMethod": [
                    {
                        "id": "#atproto",
                        "type": "Multikey",
                        "controller": did.as_str(),
                        "publicKeyMultibase": "znotvalid"
                    }
                ]
            }))
            .unwrap(),
            "unparseable",
            SourceKind::Fixture,
        )
        .unwrap();
        assert_eq!(
            unparseable_doc.signing_key().unwrap_err().kind(),
            IdentityFailureKind::InvalidSyntax
        );

        let fallback_valid_doc = decode_did_document(
            &did,
            &serde_json::to_vec(&json!({
                "id": did.as_str(),
                "verificationMethod": [
                    {
                        "id": "#atproto",
                        "type": "Multikey",
                        "controller": did.as_str(),
                        "publicKeyMultibase": "znotvalid"
                    },
                    {
                        "id": format!("{}#atproto", did.as_str()),
                        "type": "Multikey",
                        "controller": did.as_str(),
                        "publicKeyMultibase": valid_multibase
                    }
                ]
            }))
            .unwrap(),
            "fallback-valid",
            SourceKind::Fixture,
        )
        .unwrap();
        assert!(fallback_valid_doc.signing_key().unwrap().is_some());
    }
}
