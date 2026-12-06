use std::collections::BTreeSet;
use url::{Host, Url};

use crate::oauth::{constant_time_eq, sha256_base64url, OAuthAsError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedLoopbackClient {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLoopbackClient {
    pub url: Url,
    pub allowed_redirects: Vec<String>,
    pub allowed_scopes: Option<Vec<String>>,
}

pub fn validate_loopback_client_id(
    operation: &'static str,
    client_id: &str,
) -> Result<ParsedLoopbackClient, OAuthAsError> {
    let parsed = Url::parse(client_id).map_err(|err| {
        OAuthAsError::new(
            400,
            "invalid_client",
            operation,
            "client_id is not a valid URL",
        )
        .with_source(err)
    })?;
    if parsed.scheme() != "http"
        || parsed.host_str() != Some("localhost")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.fragment().is_some()
    {
        return Err(OAuthAsError::new(
            400,
            "invalid_client",
            operation,
            "only loopback http://localhost client_id is supported",
        ));
    }

    let mut allowed_redirects = Vec::new();
    let mut allowed_scopes: Option<Vec<String>> = None;
    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "redirect_uri" => {
                validate_loopback_redirect_uri(operation, value.as_ref())?;
                allowed_redirects.push(value.into_owned());
            }
            "scope" => {
                let parsed_scopes = parse_scopes(operation, value.as_ref())?;
                allowed_scopes = Some(parsed_scopes);
            }
            _ => {
                return Err(OAuthAsError::new(
                    400,
                    "invalid_client",
                    operation,
                    "unsupported query parameter in loopback client_id",
                ));
            }
        }
    }
    Ok(ParsedLoopbackClient {
        url: parsed,
        allowed_redirects,
        allowed_scopes,
    })
}

pub fn validate_loopback_redirect_uri(
    operation: &'static str,
    redirect_uri: &str,
) -> Result<Url, OAuthAsError> {
    let parsed = Url::parse(redirect_uri).map_err(|err| {
        OAuthAsError::new(
            400,
            "invalid_request",
            operation,
            "redirect_uri is not a valid URL",
        )
        .with_source(err)
    })?;
    let is_loopback_host = match parsed.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    };
    if parsed.scheme() != "http"
        || !is_loopback_host
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            operation,
            "redirect_uri must be an HTTP loopback IP address without fragment",
        ));
    }
    Ok(parsed)
}

pub fn parse_scopes(operation: &'static str, raw: &str) -> Result<Vec<String>, OAuthAsError> {
    let tokens: Vec<String> = raw
        .split(' ')
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect();
    if tokens.is_empty() {
        return Err(OAuthAsError::new(
            400,
            "invalid_scope",
            operation,
            "scope must not be empty",
        ));
    }
    if tokens
        .iter()
        .any(|token| token.bytes().any(|b| b <= 0x20 || b >= 0x7f))
    {
        return Err(OAuthAsError::new(
            400,
            "invalid_scope",
            operation,
            "scope contains invalid characters",
        ));
    }
    if !tokens.iter().any(|token| token == "atproto") {
        return Err(OAuthAsError::new(
            400,
            "invalid_scope",
            operation,
            "scope must include atproto",
        ));
    }
    Ok(tokens)
}

pub fn validate_par_client_params(
    operation: &'static str,
    client_id: &str,
    redirect_uri: &str,
    requested_scope: &str,
) -> Result<ValidatedLoopbackClient, OAuthAsError> {
    let parsed = validate_loopback_client_id(operation, client_id)?;
    let _parsed_redirect = validate_loopback_redirect_uri(operation, redirect_uri)?;

    if !parsed.allowed_redirects.is_empty()
        && !parsed
            .allowed_redirects
            .iter()
            .any(|uri| uri == redirect_uri)
    {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            operation,
            "redirect_uri is not registered in loopback client_id",
        ));
    }

    let requested = parse_scopes(operation, requested_scope)?;
    if let Some(allowed) = parsed.allowed_scopes {
        let allowed_set: BTreeSet<&str> = allowed.iter().map(String::as_str).collect();
        if !requested
            .iter()
            .all(|token| allowed_set.contains(token.as_str()))
        {
            return Err(OAuthAsError::new(
                400,
                "invalid_scope",
                operation,
                "requested scope exceeds scopes declared in client_id",
            ));
        }
    }

    Ok(ValidatedLoopbackClient {
        client_id: client_id.to_owned(),
        redirect_uri: redirect_uri.to_owned(),
        scope: requested.join(" "),
    })
}

pub fn validate_pkce_challenge(
    operation: &'static str,
    code_challenge: &str,
    code_challenge_method: &str,
) -> Result<(), OAuthAsError> {
    if code_challenge_method != "S256" {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            operation,
            "code_challenge_method must be S256",
        ));
    }
    let decoded = neco_base64::decode_url_strict(code_challenge).map_err(|err| {
        OAuthAsError::new(
            400,
            "invalid_request",
            operation,
            "code_challenge must be valid base64url",
        )
        .with_source(err)
    })?;
    if decoded.len() != 32 {
        return Err(OAuthAsError::new(
            400,
            "invalid_request",
            operation,
            "code_challenge must encode a 32-byte SHA-256 digest",
        ));
    }
    Ok(())
}

pub fn verify_pkce_s256(
    operation: &'static str,
    code_verifier: &str,
    expected_challenge: &str,
) -> Result<(), OAuthAsError> {
    if !(43..=128).contains(&code_verifier.len())
        || !code_verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(OAuthAsError::new(
            400,
            "invalid_grant",
            operation,
            "code_verifier format is invalid",
        ));
    }
    let computed = sha256_base64url(operation, code_verifier.as_bytes())?;
    if !constant_time_eq(computed.as_bytes(), expected_challenge.as_bytes()) {
        return Err(OAuthAsError::new(
            400,
            "invalid_grant",
            operation,
            "PKCE S256 code_verifier does not match code_challenge",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_client_accepts_registered_redirect_and_scope() {
        let client_id =
            "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcallback&scope=atproto+transition%3Ageneric";
        let validated = validate_par_client_params(
            "par",
            client_id,
            "http://127.0.0.1:9000/callback",
            "atproto transition:generic",
        )
        .unwrap();
        assert_eq!(validated.redirect_uri, "http://127.0.0.1:9000/callback");
        assert_eq!(validated.scope, "atproto transition:generic");
    }

    #[test]
    fn non_loopback_https_client_id_is_rejected_as_invalid_client() {
        let err = validate_par_client_params(
            "par",
            "https://client.example/client-metadata.json",
            "http://127.0.0.1:9000/callback",
            "atproto",
        )
        .unwrap_err();
        assert_eq!(err.code, "invalid_client");
    }

    #[test]
    fn redirect_uri_mismatch_is_rejected() {
        let client_id =
            "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9000%2Fcallback&scope=atproto";
        let err = validate_par_client_params(
            "par",
            client_id,
            "http://127.0.0.1:9001/callback",
            "atproto",
        )
        .unwrap_err();
        assert_eq!(err.code, "invalid_request");
    }

    #[test]
    fn pkce_s256_accepts_matching_verifier_and_rejects_mismatch() {
        let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
        let challenge = sha256_base64url("test", verifier.as_bytes()).unwrap();
        validate_pkce_challenge("par", &challenge, "S256").unwrap();
        verify_pkce_s256("token", verifier, &challenge).unwrap();
        let err = verify_pkce_s256(
            "token",
            "wrong-verifier-with-enough-length-0123456789abcdef",
            &challenge,
        )
        .unwrap_err();
        assert_eq!(err.code, "invalid_grant");
    }
}
