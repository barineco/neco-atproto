use super::OAuthNetwork;
use serde_json::{Map, Value};
use std::fmt;
use url::Url;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ServerOrigin(Url);

impl ServerOrigin {
    pub(crate) fn parse(network: OAuthNetwork, value: &str) -> Result<Self, MetadataFailure> {
        let url = match Url::parse(value) {
            Ok(url) => url,
            Err(err) => {
                let _err = err;
                return Err(MetadataFailure::invalid("server_origin"));
            }
        };
        if !network.permits_url(&url)
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(MetadataFailure::invalid("server_origin"));
        }
        Ok(Self(url))
    }

    pub(crate) fn as_url(&self) -> &Url {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResourceMetadata {
    resource: ServerOrigin,
    authorization_server: ServerOrigin,
}

impl ResourceMetadata {
    pub(crate) fn from_json(
        network: OAuthNetwork,
        fetched_resource: &ServerOrigin,
        value: &Value,
    ) -> Result<Self, MetadataFailure> {
        let object = object(value)?;
        let resource = match ServerOrigin::parse(network, string(object, "resource")?) {
            Ok(origin) => origin,
            Err(err) => {
                let _err = err;
                return Err(MetadataFailure::invalid("resource"));
            }
        };
        if resource != *fetched_resource {
            return Err(MetadataFailure::invalid("resource"));
        }
        let servers = string_array(object, "authorization_servers")?;
        if servers.len() != 1 {
            return Err(MetadataFailure::invalid("authorization_servers"));
        }
        let server = servers
            .first()
            .copied()
            .ok_or_else(|| MetadataFailure::invalid("authorization_servers"))?;
        let authorization_server = match ServerOrigin::parse(network, server) {
            Ok(origin) => origin,
            Err(err) => {
                let _err = err;
                return Err(MetadataFailure::invalid("authorization_servers"));
            }
        };
        Ok(Self {
            resource,
            authorization_server,
        })
    }

    #[cfg(test)]
    pub(crate) fn resource(&self) -> &ServerOrigin {
        &self.resource
    }

    pub(crate) fn authorization_server(&self) -> &ServerOrigin {
        &self.authorization_server
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AuthorizationAuthority {
    issuer: ServerOrigin,
    authorization_endpoint: Url,
    token_endpoint: Url,
    pushed_authorization_request_endpoint: Url,
}

impl fmt::Debug for AuthorizationAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizationAuthority")
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl AuthorizationAuthority {
    pub(crate) fn from_json(
        network: OAuthNetwork,
        fetched_issuer: &ServerOrigin,
        value: &Value,
    ) -> Result<Self, MetadataFailure> {
        let object = object(value)?;
        let issuer = match ServerOrigin::parse(network, string(object, "issuer")?) {
            Ok(origin) => origin,
            Err(err) => {
                let _err = err;
                return Err(MetadataFailure::invalid("issuer"));
            }
        };
        if issuer != *fetched_issuer {
            return Err(MetadataFailure::invalid("issuer"));
        }
        let authorization_endpoint = https_url(network, object, "authorization_endpoint")?;
        let token_endpoint = https_url(network, object, "token_endpoint")?;
        let pushed_authorization_request_endpoint =
            https_url(network, object, "pushed_authorization_request_endpoint")?;

        contains(object, "response_types_supported", "code")?;
        contains(object, "grant_types_supported", "authorization_code")?;
        contains(object, "grant_types_supported", "refresh_token")?;
        contains(object, "code_challenge_methods_supported", "S256")?;
        contains(object, "token_endpoint_auth_methods_supported", "none")?;
        contains(
            object,
            "token_endpoint_auth_methods_supported",
            "private_key_jwt",
        )?;
        let signing_algorithms =
            string_array(object, "token_endpoint_auth_signing_alg_values_supported")?;
        if !signing_algorithms.contains(&"ES256") || signing_algorithms.contains(&"none") {
            return Err(MetadataFailure::invalid(
                "token_endpoint_auth_signing_alg_values_supported",
            ));
        }
        contains(object, "scopes_supported", "atproto")?;
        required_true(object, "authorization_response_iss_parameter_supported")?;
        required_true(object, "require_pushed_authorization_requests")?;
        if object
            .get("require_request_uri_registration")
            .is_some_and(|value| value.as_bool() != Some(true))
        {
            return Err(MetadataFailure::invalid("require_request_uri_registration"));
        }
        required_true(object, "client_id_metadata_document_supported")?;
        contains(object, "dpop_signing_alg_values_supported", "ES256")?;

        Ok(Self {
            issuer,
            authorization_endpoint,
            token_endpoint,
            pushed_authorization_request_endpoint,
        })
    }

    #[cfg(test)]
    pub(crate) fn issuer(&self) -> &ServerOrigin {
        &self.issuer
    }

    pub(crate) fn authorization_endpoint(&self) -> &Url {
        &self.authorization_endpoint
    }

    pub(crate) fn token_endpoint(&self) -> &Url {
        &self.token_endpoint
    }

    pub(crate) fn pushed_authorization_request_endpoint(&self) -> &Url {
        &self.pushed_authorization_request_endpoint
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthMetadataCondition {
    ServerOrigin,
    Document,
    Resource,
    AuthorizationServers,
    Issuer,
    AuthorizationEndpoint,
    TokenEndpoint,
    PushedAuthorizationRequestEndpoint,
    ResponseTypesSupported,
    GrantTypesSupported,
    CodeChallengeMethodsSupported,
    TokenEndpointAuthMethodsSupported,
    TokenEndpointAuthSigningAlgorithms,
    ScopesSupported,
    AuthorizationResponseIssuerSupported,
    RequirePushedAuthorizationRequests,
    RequireRequestUriRegistration,
    ClientIdMetadataDocumentSupported,
    DpopSigningAlgorithms,
}
impl OAuthMetadataCondition {
    pub fn field_name(self) -> &'static str {
        match self {
            Self::ServerOrigin => "server_origin",
            Self::Document => "document",
            Self::Resource => "resource",
            Self::AuthorizationServers => "authorization_servers",
            Self::Issuer => "issuer",
            Self::AuthorizationEndpoint => "authorization_endpoint",
            Self::TokenEndpoint => "token_endpoint",
            Self::PushedAuthorizationRequestEndpoint => "pushed_authorization_request_endpoint",
            Self::ResponseTypesSupported => "response_types_supported",
            Self::GrantTypesSupported => "grant_types_supported",
            Self::CodeChallengeMethodsSupported => "code_challenge_methods_supported",
            Self::TokenEndpointAuthMethodsSupported => "token_endpoint_auth_methods_supported",
            Self::TokenEndpointAuthSigningAlgorithms => {
                "token_endpoint_auth_signing_alg_values_supported"
            }
            Self::ScopesSupported => "scopes_supported",
            Self::AuthorizationResponseIssuerSupported => {
                "authorization_response_iss_parameter_supported"
            }
            Self::RequirePushedAuthorizationRequests => "require_pushed_authorization_requests",
            Self::RequireRequestUriRegistration => "require_request_uri_registration",
            Self::ClientIdMetadataDocumentSupported => "client_id_metadata_document_supported",
            Self::DpopSigningAlgorithms => "dpop_signing_alg_values_supported",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct MetadataFailure {
    pub(crate) field: OAuthMetadataCondition,
}

impl MetadataFailure {
    fn invalid(field: &'static str) -> Self {
        Self {
            field: match field {
                "server_origin" => OAuthMetadataCondition::ServerOrigin,
                "resource" => OAuthMetadataCondition::Resource,
                "authorization_servers" => OAuthMetadataCondition::AuthorizationServers,
                "issuer" => OAuthMetadataCondition::Issuer,
                "authorization_endpoint" => OAuthMetadataCondition::AuthorizationEndpoint,
                "token_endpoint" => OAuthMetadataCondition::TokenEndpoint,
                "pushed_authorization_request_endpoint" => {
                    OAuthMetadataCondition::PushedAuthorizationRequestEndpoint
                }
                "response_types_supported" => OAuthMetadataCondition::ResponseTypesSupported,
                "grant_types_supported" => OAuthMetadataCondition::GrantTypesSupported,
                "code_challenge_methods_supported" => {
                    OAuthMetadataCondition::CodeChallengeMethodsSupported
                }
                "token_endpoint_auth_methods_supported" => {
                    OAuthMetadataCondition::TokenEndpointAuthMethodsSupported
                }
                "token_endpoint_auth_signing_alg_values_supported" => {
                    OAuthMetadataCondition::TokenEndpointAuthSigningAlgorithms
                }
                "scopes_supported" => OAuthMetadataCondition::ScopesSupported,
                "authorization_response_iss_parameter_supported" => {
                    OAuthMetadataCondition::AuthorizationResponseIssuerSupported
                }
                "require_pushed_authorization_requests" => {
                    OAuthMetadataCondition::RequirePushedAuthorizationRequests
                }
                "require_request_uri_registration" => {
                    OAuthMetadataCondition::RequireRequestUriRegistration
                }
                "client_id_metadata_document_supported" => {
                    OAuthMetadataCondition::ClientIdMetadataDocumentSupported
                }
                "dpop_signing_alg_values_supported" => {
                    OAuthMetadataCondition::DpopSigningAlgorithms
                }
                _ => OAuthMetadataCondition::Document,
            },
        }
    }
}

impl fmt::Debug for MetadataFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MetadataFailure")
            .field("condition", &"invalid_metadata")
            .field("field", &self.field)
            .finish()
    }
}

impl fmt::Display for MetadataFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "OAuth metadata condition=invalid_metadata field={}",
            self.field.field_name()
        )
    }
}

impl std::error::Error for MetadataFailure {}

fn object(value: &Value) -> Result<&Map<String, Value>, MetadataFailure> {
    value
        .as_object()
        .ok_or_else(|| MetadataFailure::invalid("document"))
}

fn string<'a>(
    object: &'a Map<String, Value>,
    field: &'static str,
) -> Result<&'a str, MetadataFailure> {
    object
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| MetadataFailure::invalid(field))
}

fn string_array<'a>(
    object: &'a Map<String, Value>,
    field: &'static str,
) -> Result<Vec<&'a str>, MetadataFailure> {
    object
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| MetadataFailure::invalid(field))?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| MetadataFailure::invalid(field))
        })
        .collect()
}

fn contains(
    object: &Map<String, Value>,
    field: &'static str,
    expected: &str,
) -> Result<(), MetadataFailure> {
    if string_array(object, field)?.contains(&expected) {
        Ok(())
    } else {
        Err(MetadataFailure::invalid(field))
    }
}

fn required_true(object: &Map<String, Value>, field: &'static str) -> Result<(), MetadataFailure> {
    if object.get(field).and_then(Value::as_bool) == Some(true) {
        Ok(())
    } else {
        Err(MetadataFailure::invalid(field))
    }
}

fn https_url(
    network: OAuthNetwork,
    object: &Map<String, Value>,
    field: &'static str,
) -> Result<Url, MetadataFailure> {
    let url = match Url::parse(string(object, field)?) {
        Ok(url) => url,
        Err(err) => {
            let _err = err;
            return Err(MetadataFailure::invalid(field));
        }
    };
    if network.permits_url(&url) {
        Ok(url)
    } else {
        Err(MetadataFailure::invalid(field))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn origin(value: &str) -> ServerOrigin {
        ServerOrigin::parse(OAuthNetwork::Public, value).unwrap()
    }

    fn resource_metadata() -> Value {
        json!({
            "resource": "https://pds.example",
            "authorization_servers": ["https://auth.example:8443"]
        })
    }

    fn authorization_metadata() -> Value {
        json!({
            "issuer": "https://auth.example:8443",
            "authorization_endpoint": "https://auth.example/authorize",
            "token_endpoint": "https://auth.example/token",
            "pushed_authorization_request_endpoint": "https://auth.example/par",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
            "scopes_supported": ["atproto"],
            "authorization_response_iss_parameter_supported": true,
            "require_pushed_authorization_requests": true,
            "require_request_uri_registration": true,
            "client_id_metadata_document_supported": true,
            "dpop_signing_alg_values_supported": ["ES256"]
        })
    }

    #[test]
    fn resource_metadata_binds_the_resource_to_one_authorization_origin() {
        let metadata = ResourceMetadata::from_json(
            OAuthNetwork::Public,
            &origin("https://pds.example"),
            &resource_metadata(),
        )
        .unwrap();
        assert_eq!(
            metadata.resource().as_url().as_str(),
            "https://pds.example/"
        );
        assert_eq!(
            metadata.authorization_server().as_url().as_str(),
            "https://auth.example:8443/"
        );
    }

    #[test]
    fn resource_metadata_rejects_each_invalid_binding_mutation() {
        let mutations: &[(&str, Value)] = &[
            ("document", json!([])),
            (
                "resource",
                json!({"authorization_servers":["https://auth.example"]}),
            ),
            (
                "resource",
                json!({"resource":"https://other.example","authorization_servers":["https://auth.example"]}),
            ),
            (
                "authorization_servers",
                json!({"resource":"https://pds.example","authorization_servers":[]}),
            ),
            (
                "authorization_servers",
                json!({"resource":"https://pds.example","authorization_servers":["https://one.example","https://two.example"]}),
            ),
            (
                "authorization_servers",
                json!({"resource":"https://pds.example","authorization_servers":["http://auth.example"]}),
            ),
            (
                "authorization_servers",
                json!({"resource":"https://pds.example","authorization_servers":["https://auth.example/path"]}),
            ),
        ];
        for (field, value) in mutations {
            let failure = ResourceMetadata::from_json(
                OAuthNetwork::Public,
                &origin("https://pds.example"),
                value,
            )
            .unwrap_err();
            assert_eq!(failure.field.field_name(), *field);
        }
    }

    #[test]
    fn authorization_metadata_retains_only_validated_routing_values() {
        let authority = AuthorizationAuthority::from_json(
            OAuthNetwork::Public,
            &origin("https://auth.example:8443"),
            &authorization_metadata(),
        )
        .unwrap();
        assert_eq!(
            authority.issuer().as_url().as_str(),
            "https://auth.example:8443/"
        );
        assert_eq!(authority.authorization_endpoint().path(), "/authorize");
        assert_eq!(authority.token_endpoint().path(), "/token");
        assert_eq!(
            authority.pushed_authorization_request_endpoint().path(),
            "/par"
        );

        let mut request_uri_registration_absent = authorization_metadata();
        request_uri_registration_absent
            .as_object_mut()
            .unwrap()
            .remove("require_request_uri_registration");
        assert!(AuthorizationAuthority::from_json(
            OAuthNetwork::Public,
            &origin("https://auth.example:8443"),
            &request_uri_registration_absent,
        )
        .is_ok());

        let mut endpoints_with_components = authorization_metadata();
        endpoints_with_components["authorization_endpoint"] =
            json!("https://client:secret@auth.example/authorize?prompt=login#result");
        assert!(AuthorizationAuthority::from_json(
            OAuthNetwork::Public,
            &origin("https://auth.example:8443"),
            &endpoints_with_components,
        )
        .is_ok());
    }

    #[test]
    fn authorization_metadata_rejects_each_required_predicate_mutation() {
        let mutations: &[(&str, &str, Value)] = &[
            ("issuer", "issuer", json!("https://other.example")),
            ("issuer", "issuer", json!("https://auth.example:8443/path")),
            (
                "authorization_endpoint",
                "authorization_endpoint",
                json!("http://auth.example/authorize"),
            ),
            (
                "token_endpoint",
                "token_endpoint",
                json!("http://auth.example/token"),
            ),
            (
                "pushed_authorization_request_endpoint",
                "pushed_authorization_request_endpoint",
                json!("http://auth.example/par"),
            ),
            (
                "response_types_supported",
                "response_types_supported",
                json!([]),
            ),
            (
                "grant_types_supported",
                "grant_types_supported",
                json!(["refresh_token"]),
            ),
            (
                "grant_types_supported",
                "grant_types_supported",
                json!(["authorization_code"]),
            ),
            (
                "code_challenge_methods_supported",
                "code_challenge_methods_supported",
                json!(["plain"]),
            ),
            (
                "token_endpoint_auth_methods_supported",
                "token_endpoint_auth_methods_supported",
                json!(["private_key_jwt"]),
            ),
            (
                "token_endpoint_auth_methods_supported",
                "token_endpoint_auth_methods_supported",
                json!(["none"]),
            ),
            (
                "token_endpoint_auth_signing_alg_values_supported",
                "token_endpoint_auth_signing_alg_values_supported",
                json!(["RS256"]),
            ),
            (
                "token_endpoint_auth_signing_alg_values_supported",
                "token_endpoint_auth_signing_alg_values_supported",
                json!(["ES256", "none"]),
            ),
            ("scopes_supported", "scopes_supported", json!(["openid"])),
            (
                "authorization_response_iss_parameter_supported",
                "authorization_response_iss_parameter_supported",
                json!(false),
            ),
            (
                "require_pushed_authorization_requests",
                "require_pushed_authorization_requests",
                json!(false),
            ),
            (
                "require_request_uri_registration",
                "require_request_uri_registration",
                json!(false),
            ),
            (
                "client_id_metadata_document_supported",
                "client_id_metadata_document_supported",
                json!(false),
            ),
            (
                "dpop_signing_alg_values_supported",
                "dpop_signing_alg_values_supported",
                json!(["RS256"]),
            ),
        ];
        for (mutation, field, replacement) in mutations {
            let mut metadata = authorization_metadata();
            metadata[*mutation] = replacement.clone();
            let failure = AuthorizationAuthority::from_json(
                OAuthNetwork::Public,
                &origin("https://auth.example:8443"),
                &metadata,
            )
            .unwrap_err();
            assert_eq!(failure.field.field_name(), *field, "mutation={mutation}");
        }
    }

    #[test]
    fn metadata_failure_does_not_include_input_values() {
        let secret = "metadata-secret-sentinel";
        let mut metadata = authorization_metadata();
        metadata["issuer"] = json!(secret);
        let failure = AuthorizationAuthority::from_json(
            OAuthNetwork::Public,
            &origin("https://auth.example:8443"),
            &metadata,
        )
        .unwrap_err();
        let rendered = format!("{failure:?} {failure}");
        assert!(!rendered.contains(secret));
    }
    #[test]
    fn development_permits_only_loopback_http_origins_and_endpoints() {
        for host in ["localhost", "127.0.0.1", "127.0.0.2", "[::1]"] {
            let resource = format!("http://{host}:2583");
            assert!(ServerOrigin::parse(OAuthNetwork::Public, &resource).is_err());
            let origin = ServerOrigin::parse(OAuthNetwork::Development, &resource).unwrap();
            let resource_json = json!({"resource": resource, "authorization_servers": [resource]});
            assert!(ResourceMetadata::from_json(
                OAuthNetwork::Development,
                &origin,
                &resource_json
            )
            .is_ok());
            assert!(
                ResourceMetadata::from_json(OAuthNetwork::Public, &origin, &resource_json).is_err()
            );
            let mut metadata = authorization_metadata();
            metadata["issuer"] = json!(resource);
            for (field, path) in [
                ("authorization_endpoint", "authorize"),
                ("token_endpoint", "token"),
                ("pushed_authorization_request_endpoint", "par"),
            ] {
                let endpoint = format!("{resource}/{path}");
                metadata[field] = json!(endpoint);
                assert!(
                    super::super::values::endpoint(OAuthNetwork::Development, &endpoint).is_ok()
                );
                assert!(super::super::values::endpoint(OAuthNetwork::Public, &endpoint).is_err());
            }
            assert!(AuthorizationAuthority::from_json(
                OAuthNetwork::Development,
                &origin,
                &metadata
            )
            .is_ok());
            assert!(
                AuthorizationAuthority::from_json(OAuthNetwork::Public, &origin, &metadata)
                    .is_err()
            );
            metadata["token_endpoint"] = json!("http://example.com/token");
            assert!(AuthorizationAuthority::from_json(
                OAuthNetwork::Development,
                &origin,
                &metadata
            )
            .is_err());
        }
        for origin in [
            "http://example.com",
            "http://pds.localhost",
            "http://10.0.0.1",
            "http://[fc00::1]",
        ] {
            assert!(ServerOrigin::parse(OAuthNetwork::Development, origin).is_err());
            assert!(super::super::values::endpoint(OAuthNetwork::Development, origin).is_err());
        }
    }
}
