use crate::did_key::parse_did_key;
use crate::failure::{IdentityFailure, IdentityFailureKind};
use crate::types::{DidDocument, SourceKind};
use neco_atproto_core::{Did, Handle};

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
    let value: serde_json::Value =
        serde_json::from_slice(raw).map_err(|_| fail("document", "malformed JSON"))?;
    if !value.is_object() {
        return Err(fail("document", "document must be an object"));
    }
    let id = value
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| fail("id", "document DID missing"))?;
    let id = Did::new(id).map_err(|e| {
        fail("id", "invalid DID syntax").with_witness(format!("{:?}", e.condition()))
    })?;
    if &id != expected_did {
        return Err(fail("id", "document DID differs from requested DID").with_witness(id.as_str()));
    }
    let claimed_handle = match value.get("alsoKnownAs") {
        None => None,
        Some(serde_json::Value::Array(values)) => values
            .iter()
            .filter_map(|v| v.as_str())
            .filter_map(|v| v.strip_prefix("at://"))
            .find_map(|v| Handle::new(v).ok()),
        _ => return Err(fail("alsoKnownAs", "claim list must be an array")),
    };
    let matches_id = |value: Option<&serde_json::Value>, fragment: &str| {
        value.and_then(|v| v.as_str()).is_some_and(|v| {
            v == format!("#{fragment}") || v == format!("{}#{fragment}", id.as_str())
        })
    };
    let pds_endpoint = match value.get("service") {
        None => Ok(None),
        Some(serde_json::Value::Array(services)) => {
            let selected = services.iter().enumerate().find(|(_, service)| {
                matches_id(service.get("id"), "atproto_pds")
                    && service.get("type").and_then(|v| v.as_str())
                        == Some("AtprotoPersonalDataServer")
            });
            match selected {
                None => Ok(None),
                Some((index, service)) => {
                    let locator = format!("service[{index}].serviceEndpoint");
                    let endpoint = service.get("serviceEndpoint").and_then(|v| v.as_str());
                    match endpoint.and_then(|e| url::Url::parse(e).ok()) {
                        Some(url)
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
    let signing_key = match value.get("verificationMethod") {
        None => None,
        Some(serde_json::Value::Array(methods)) => methods
            .iter()
            .filter(|method| {
                matches_id(method.get("id"), "atproto")
                    && method.get("type").and_then(|v| v.as_str()) == Some("Multikey")
                    && method.get("controller").and_then(|v| v.as_str()) == Some(id.as_str())
            })
            .filter_map(|method| method.get("publicKeyMultibase").and_then(|v| v.as_str()))
            .find_map(|multibase| parse_did_key(&format!("did:key:{multibase}")).ok()),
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
