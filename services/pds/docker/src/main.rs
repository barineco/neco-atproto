use std::io::Write;
use std::net::SocketAddr;

use std::sync::{Arc, Mutex};

use neco_atproto_core::Did;
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::plc_directory::{
    PlcDirectoryTransport, PlcPostRequest, PlcSubmissionObservation,
};
use neco_atproto_identity::resolver::{ResolutionEnvironment, ResolvingIdentity};
use neco_atproto_identity::{StandardIdentityTransport, IDENTITY_HTTP_BODY_LIMITS};
use neco_atproto_pds::api::PdsSigningKey;
use neco_atproto_pds::plc_directory::{validate_plc_post_request, TransportPlcDirectoryPort};
use neco_atproto_pds::signing::FileRepositoryKeyPort;
use neco_atproto_pds::{PdsBuilder, PdsError};
use neco_atproto_xrpc::transport::{RawHeaderField, RawHttpResponse};

fn identity_executor(endpoint: &str) -> neco_atproto_xrpc::HttpHostAdapter {
    neco_atproto_xrpc::HttpHostAdapter::new(
        endpoint,
        "PDS identity resolution",
        necoherence::network_effect::HostConfiguration {
            request_body_limit: IDENTITY_HTTP_BODY_LIMITS.0.into(),
            response_body_limit: IDENTITY_HTTP_BODY_LIMITS.1.into(),
            cancellation: None,
            monotonic_clock: None,
        },
    )
}

fn web_executor(host: &str) -> neco_atproto_xrpc::HttpHostAdapter {
    let scheme = if host.split(':').next() == Some("localhost") {
        "http"
    } else {
        "https"
    };
    identity_executor(&format!("{scheme}://{host}"))
}

#[derive(Clone)]
struct HttpPlcDirectoryTransport;

impl PlcDirectoryTransport for HttpPlcDirectoryTransport {
    fn fetch_audit_log(&mut self, directory: &str, did: &Did) -> Result<Vec<u8>, IdentityFailure> {
        let mut transport = neco_atproto_identity::plc_directory::HttpPlcDirectoryTransport::new(
            identity_executor(directory),
        );
        transport.fetch_audit_log(directory, did)
    }
    fn submit(
        &mut self,
        request: &PlcPostRequest,
    ) -> Result<PlcSubmissionObservation, IdentityFailure> {
        validate_plc_post_request(request)?;
        let fail = |error: ureq::Error| {
            IdentityFailure::new(
                IdentityFailureKind::Network,
                "submit_plc_operation",
                request.url(),
                "response",
                "PLC directory request failed",
            )
            .with_witness(error.to_string())
        };
        let agent = ureq::Agent::config_builder()
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .http_status_as_error(false)
            .build()
            .new_agent();
        let mut response = agent
            .post(request.url())
            .header("content-type", request.content_type())
            .send(request.body())
            .map_err(&fail)?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| RawHeaderField {
                name: name.as_str().into(),
                value: value.as_bytes().to_vec(),
            })
            .collect();
        let body = response.body_mut().read_to_vec().map_err(fail)?;
        let raw = RawHttpResponse {
            status: status.into(),
            headers,
            body,
        };
        PlcSubmissionObservation::from_response(request, raw, request.url())
    }
}

fn env_required(key: &str) -> Result<String, String> {
    std::env::var(key).map_err(|_| format!("environment variable {key} is not set"))
}

fn env_optional(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_owned())
}

fn env_optional_nonempty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn parse_admin_password(raw: Option<&str>) -> Option<String> {
    raw.map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn parse_invite_code_required(raw: Option<&str>) -> bool {
    raw.map(str::trim)
        .is_some_and(|value| value.eq_ignore_ascii_case("true") || value == "1")
}

fn parse_available_user_domains(raw: Option<&str>) -> Vec<String> {
    raw.map(|value| {
        value
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_owned)
            .collect()
    })
    .unwrap_or_default()
}

fn parse_hex_secret(key: &str, hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err(format!(
            "{key} must be 64 hex characters (got {})",
            hex.len()
        ));
    }
    let mut secret = [0u8; 32];
    for (i, byte) in secret.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("failed to parse {key}: {e}"))?;
    }
    Ok(secret)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = env_optional("PDS_PORT", "2583")
        .parse()
        .map_err(|e| format!("failed to parse PDS_PORT: {e}"))?;
    let server_did_str = env_required("PDS_SERVER_DID")?;
    let jwt_secret_hex = env_required("PDS_JWT_SECRET")?;
    let endpoint = env_optional("PDS_ENDPOINT", "http://localhost:2583");
    let data_dir = env_required("PDS_DATA_DIR")?;
    let plc_secret_hex = env_required("PDS_PLC_SIGNING_KEY")?;
    let identity_resolver_endpoint = env_required("PDS_IDENTITY_RESOLVER_ENDPOINT")?;
    let plc_directory_endpoint = env_required("PDS_PLC_DIRECTORY_ENDPOINT")?;
    let available_user_domains =
        parse_available_user_domains(std::env::var("PDS_AVAILABLE_USER_DOMAINS").ok().as_deref());
    let contact_email = env_optional_nonempty("PDS_CONTACT_EMAIL");
    let admin_password = parse_admin_password(std::env::var("PDS_ADMIN_PASSWORD").ok().as_deref());
    let invite_code_required =
        parse_invite_code_required(std::env::var("PDS_INVITE_CODE_REQUIRED").ok().as_deref());
    if identity_resolver_endpoint.trim().is_empty() {
        return Err("PDS_IDENTITY_RESOLVER_ENDPOINT must not be empty".into());
    }
    if plc_directory_endpoint.trim().is_empty() {
        return Err("PDS_PLC_DIRECTORY_ENDPOINT must not be empty".into());
    }

    let server_did =
        Did::new(server_did_str).map_err(|e| format!("invalid PDS_SERVER_DID: {e:?}"))?;
    let jwt_secret = parse_hex_secret("PDS_JWT_SECRET", &jwt_secret_hex)?;
    let plc_secret = parse_hex_secret("PDS_PLC_SIGNING_KEY", &plc_secret_hex)?;
    let repository_keys =
        FileRepositoryKeyPort::open(std::path::Path::new(&data_dir).join("repository-keys"))?;
    let identity_resolver = ResolvingIdentity::new(
        StandardIdentityTransport::new(
            identity_executor(&identity_resolver_endpoint),
            identity_executor(&env_optional("PDS_DID_PLC_URL", "https://plc.directory")),
            web_executor,
        ),
        ResolutionEnvironment::Public,
    );
    let plc_directory = TransportPlcDirectoryPort::new(
        plc_directory_endpoint,
        Arc::new(Mutex::new(HttpPlcDirectoryTransport)),
    )
    .map_err(|error| format!("invalid PLC directory configuration: {error:?}"))?;

    let addr = SocketAddr::from(([0, 0, 0, 0], port));

    let mut builder = PdsBuilder::new(server_did)
        .jwt_secret(jwt_secret)
        .pds_endpoint(endpoint)
        .available_user_domains(available_user_domains)
        .data_dir(&data_dir)
        .plc_signer(Arc::new(PdsSigningKey::from_bytes(plc_secret)?))
        .repository_key_port(Arc::new(repository_keys))
        .identity_resolver(Arc::new(Mutex::new(identity_resolver)))
        .plc_directory(Arc::new(plc_directory))
        .enable_firehose();
    if let Some(email) = contact_email {
        builder = builder.contact_email(email);
    }
    if let Some(password) = admin_password {
        builder = builder.admin_password(password);
    }
    builder = builder.invite_code_required(invite_code_required);
    let app = builder.build_file()?;

    let _ = writeln!(std::io::stderr().lock(), "PDS listening on {addr}");
    app.serve(addr)
        .map_err(|e: PdsError| format!("failed to start PDS: {e:?}"))?;

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        let _ = writeln!(std::io::stderr().lock(), "error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_admin_password_trims_and_rejects_empty() {
        assert_eq!(parse_admin_password(None), None);
        assert_eq!(parse_admin_password(Some("")), None);
        assert_eq!(parse_admin_password(Some("   ")), None);
        assert_eq!(
            parse_admin_password(Some("  secret-pass  ")),
            Some("secret-pass".to_owned())
        );
    }

    #[test]
    fn parse_invite_code_required_accepts_true_and_one() {
        assert!(!parse_invite_code_required(None));
        assert!(!parse_invite_code_required(Some("")));
        assert!(!parse_invite_code_required(Some("false")));
        assert!(!parse_invite_code_required(Some("0")));
        assert!(!parse_invite_code_required(Some("yes")));
        assert!(parse_invite_code_required(Some("true")));
        assert!(parse_invite_code_required(Some("TRUE")));
        assert!(parse_invite_code_required(Some(" True ")));
        assert!(parse_invite_code_required(Some("1")));
        assert!(parse_invite_code_required(Some(" 1 ")));
    }
}
