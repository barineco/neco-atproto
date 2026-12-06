use serde_json::{json, Value};

pub fn normalize_issuer_origin(pds_endpoint: &str) -> String {
    pds_endpoint.trim().trim_end_matches('/').to_owned()
}

pub fn protected_resource_metadata(pds_endpoint: &str) -> Value {
    let origin = normalize_issuer_origin(pds_endpoint);
    json!({
        "resource": origin,
        "authorization_servers": [origin],
        "scopes_supported": ["atproto"],
        "bearer_methods_supported": ["header"],
    })
}

pub fn authorization_server_metadata(pds_endpoint: &str) -> Value {
    let origin = normalize_issuer_origin(pds_endpoint);
    json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}/oauth/authorize"),
        "token_endpoint": format!("{origin}/oauth/token"),
        "pushed_authorization_request_endpoint": format!("{origin}/oauth/par"),
        "revocation_endpoint": format!("{origin}/oauth/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["atproto", "transition:generic", "transition:chat.bsky"],
        "authorization_response_iss_parameter_supported": true,
        "require_pushed_authorization_requests": true,
        "require_request_uri_registration": true,
        "client_id_metadata_document_supported": true,
        "dpop_signing_alg_values_supported": ["ES256"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_resource_metadata_exposes_normalized_origin() {
        let meta = protected_resource_metadata("http://127.0.0.1:2583/");
        assert_eq!(meta["resource"], "http://127.0.0.1:2583");
        assert_eq!(
            meta["authorization_servers"],
            json!(["http://127.0.0.1:2583"])
        );
    }

    #[test]
    fn authorization_server_metadata_declares_all_atproto_required_fields() {
        let meta = authorization_server_metadata("http://127.0.0.1:2583/");
        assert_eq!(meta["issuer"], "http://127.0.0.1:2583");
        assert_eq!(
            meta["authorization_endpoint"],
            "http://127.0.0.1:2583/oauth/authorize"
        );
        assert_eq!(meta["token_endpoint"], "http://127.0.0.1:2583/oauth/token");
        assert_eq!(
            meta["pushed_authorization_request_endpoint"],
            "http://127.0.0.1:2583/oauth/par"
        );
        assert_eq!(
            meta["revocation_endpoint"],
            "http://127.0.0.1:2583/oauth/revoke"
        );
        assert_eq!(meta["response_types_supported"], json!(["code"]));
        assert_eq!(
            meta["grant_types_supported"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(meta["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(
            meta["token_endpoint_auth_methods_supported"],
            json!(["none", "private_key_jwt"])
        );
        assert_eq!(
            meta["token_endpoint_auth_signing_alg_values_supported"],
            json!(["ES256"])
        );
        assert_eq!(meta["authorization_response_iss_parameter_supported"], true);
        assert_eq!(meta["require_pushed_authorization_requests"], true);
        assert_eq!(meta["require_request_uri_registration"], true);
        assert_eq!(meta["client_id_metadata_document_supported"], true);
        assert_eq!(meta["dpop_signing_alg_values_supported"], json!(["ES256"]));
    }
}
