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
            .with_source(error)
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
            .map_err(fail)?;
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

#[derive(Debug)]
struct EnvFailure {
    key: &'static str,
    source: std::env::VarError,
}

impl std::fmt::Display for EnvFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.source {
            std::env::VarError::NotPresent => {
                write!(formatter, "environment variable {} is not set", self.key)
            }
            std::env::VarError::NotUnicode(_) => {
                write!(
                    formatter,
                    "environment variable {} is not valid unicode",
                    self.key
                )
            }
        }
    }
}

impl std::error::Error for EnvFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

#[derive(Debug)]
enum DockerFailure {
    Env(EnvFailure),
    EmptyEnv {
        key: &'static str,
    },
    HexLength {
        key: &'static str,
        actual: usize,
    },
    HexSecret {
        key: &'static str,
        index: usize,
        source: std::num::ParseIntError,
    },
    Run {
        context: &'static str,
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

impl std::fmt::Display for DockerFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Env(failure) => failure.fmt(formatter),
            Self::EmptyEnv { key } => write!(formatter, "{key} must not be empty"),
            Self::HexLength { key, actual } => {
                write!(formatter, "{key} must be 64 hex characters (got {actual})")
            }
            Self::HexSecret { key, index, source } => {
                write!(formatter, "failed to parse {key} at byte {index}: {source}")
            }
            Self::Run { context, source } => write!(formatter, "{context}: {source}"),
        }
    }
}

impl std::error::Error for DockerFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Env(failure) => Some(failure),
            Self::HexSecret { source, .. } => Some(source),
            Self::Run { source, .. } => Some(source.as_ref()),
            Self::EmptyEnv { .. } | Self::HexLength { .. } => None,
        }
    }
}

fn env_required(
    key: &'static str,
    lookup: &impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<String, EnvFailure> {
    lookup(key).map_err(|source| EnvFailure { key, source })
}

fn env_optional(
    key: &'static str,
    default: &str,
    lookup: &impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<String, EnvFailure> {
    match lookup(key) {
        Ok(value) => Ok(value),
        Err(std::env::VarError::NotPresent) => Ok(default.to_owned()),
        Err(source @ std::env::VarError::NotUnicode(_)) => Err(EnvFailure { key, source }),
    }
}

fn env_optional_present_from(
    key: &'static str,
    lookup: &impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Option<String>, EnvFailure> {
    match lookup(key) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(source @ std::env::VarError::NotUnicode(_)) => Err(EnvFailure { key, source }),
    }
}

fn env_optional_nonempty_from(
    key: &'static str,
    lookup: &impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<Option<String>, EnvFailure> {
    Ok(env_optional_present_from(key, lookup)?
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty()))
}

fn parse_admin_password(raw: Option<&str>) -> Option<String> {
    raw.filter(|value| !value.is_empty()).map(str::to_owned)
}

fn parse_invite_code_required(raw: Option<&str>) -> bool {
    matches!(raw, Some("true") | Some("1"))
}

struct DockerSettings {
    port: u16,
    server_did: Did,
    jwt_secret: [u8; 32],
    endpoint: String,
    data_dir: String,
    plc_secret: [u8; 32],
    identity_resolver_endpoint: String,
    plc_directory_endpoint: String,
    did_plc_url: String,
    available_user_domains: Vec<String>,
    contact_email: Option<String>,
    admin_password: Option<String>,
    invite_code_required: bool,
}

fn settings_from_lookup(
    lookup: &impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<DockerSettings, DockerFailure> {
    let port: u16 = env_optional("PDS_PORT", "2583", lookup)
        .map_err(DockerFailure::Env)?
        .parse()
        .map_err(|source| DockerFailure::Run {
            context: "failed to parse PDS_PORT",
            source: Box::new(source),
        })?;
    let server_did_str = env_required("PDS_SERVER_DID", lookup).map_err(DockerFailure::Env)?;
    let jwt_secret_hex = env_required("PDS_JWT_SECRET", lookup).map_err(DockerFailure::Env)?;
    let endpoint = env_optional("PDS_ENDPOINT", "http://localhost:2583", lookup)
        .map_err(DockerFailure::Env)?;
    let data_dir = env_required("PDS_DATA_DIR", lookup).map_err(DockerFailure::Env)?;
    let plc_secret_hex = env_required("PDS_PLC_SIGNING_KEY", lookup).map_err(DockerFailure::Env)?;
    let identity_resolver_endpoint =
        env_required("PDS_IDENTITY_RESOLVER_ENDPOINT", lookup).map_err(DockerFailure::Env)?;
    let plc_directory_endpoint =
        env_required("PDS_PLC_DIRECTORY_ENDPOINT", lookup).map_err(DockerFailure::Env)?;
    let did_plc_url = env_optional("PDS_DID_PLC_URL", "https://plc.directory", lookup)
        .map_err(DockerFailure::Env)?;
    let available_user_domains = parse_available_user_domains(
        env_optional_present_from("PDS_AVAILABLE_USER_DOMAINS", lookup)
            .map_err(DockerFailure::Env)?
            .as_deref(),
    );
    let contact_email =
        env_optional_nonempty_from("PDS_CONTACT_EMAIL", lookup).map_err(DockerFailure::Env)?;
    let admin_password = parse_admin_password(
        env_optional_present_from("PDS_ADMIN_PASSWORD", lookup)
            .map_err(DockerFailure::Env)?
            .as_deref(),
    );
    let invite_code_required = parse_invite_code_required(
        env_optional_present_from("PDS_INVITE_CODE_REQUIRED", lookup)
            .map_err(DockerFailure::Env)?
            .as_deref(),
    );
    if identity_resolver_endpoint.trim().is_empty() {
        return Err(DockerFailure::EmptyEnv {
            key: "PDS_IDENTITY_RESOLVER_ENDPOINT",
        });
    }
    if plc_directory_endpoint.trim().is_empty() {
        return Err(DockerFailure::EmptyEnv {
            key: "PDS_PLC_DIRECTORY_ENDPOINT",
        });
    }

    let server_did = Did::new(server_did_str).map_err(|source| DockerFailure::Run {
        context: "invalid PDS_SERVER_DID",
        source: Box::new(source),
    })?;
    let jwt_secret = parse_hex_secret("PDS_JWT_SECRET", &jwt_secret_hex)?;
    let plc_secret = parse_hex_secret("PDS_PLC_SIGNING_KEY", &plc_secret_hex)?;

    Ok(DockerSettings {
        port,
        server_did,
        jwt_secret,
        endpoint,
        data_dir,
        plc_secret,
        identity_resolver_endpoint,
        plc_directory_endpoint,
        did_plc_url,
        available_user_domains,
        contact_email,
        admin_password,
        invite_code_required,
    })
}

fn apply_settings(settings: DockerSettings, mut builder: PdsBuilder) -> PdsBuilder {
    builder = builder
        .jwt_secret(settings.jwt_secret)
        .pds_endpoint(settings.endpoint)
        .available_user_domains(settings.available_user_domains)
        .data_dir(&settings.data_dir)
        .invite_code_required(settings.invite_code_required);
    if let Some(email) = settings.contact_email {
        builder = builder.contact_email(email);
    }
    if let Some(password) = settings.admin_password {
        builder = builder.admin_password(password);
    }
    builder
}

fn parse_available_user_domains(raw: Option<&str>) -> Vec<String> {
    match raw {
        Some(value) => value
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_owned)
            .collect(),
        None => Vec::new(),
    }
}

fn parse_hex_secret(key: &'static str, hex: &str) -> Result<[u8; 32], DockerFailure> {
    if hex.len() != 64 {
        return Err(DockerFailure::HexLength {
            key,
            actual: hex.len(),
        });
    }
    let mut secret = [0u8; 32];
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    for (index, (byte, pair)) in secret.iter_mut().zip(pairs).enumerate() {
        let pair_text = std::str::from_utf8(pair).map_err(|source| DockerFailure::Run {
            context: "non-UTF-8 hex secret",
            source: Box::new(source),
        })?;
        *byte = u8::from_str_radix(pair_text, 16).map_err(|source| DockerFailure::HexSecret {
            key,
            index,
            source,
        })?;
    }
    Ok(secret)
}

fn run_with(
    lookup: impl Fn(&str) -> Result<String, std::env::VarError>,
) -> Result<(), DockerFailure> {
    let settings = settings_from_lookup(&lookup)?;
    let repository_keys = FileRepositoryKeyPort::open(
        std::path::Path::new(&settings.data_dir).join("repository-keys"),
    )
    .map_err(|source| DockerFailure::Run {
        context: "failed to open repository key port",
        source: Box::new(source),
    })?;
    let identity_resolver = ResolvingIdentity::new(
        StandardIdentityTransport::new(
            identity_executor(&settings.identity_resolver_endpoint),
            identity_executor(&settings.did_plc_url),
            web_executor,
        ),
        ResolutionEnvironment::Public,
    );
    let plc_directory = TransportPlcDirectoryPort::new(
        settings.plc_directory_endpoint.clone(),
        Arc::new(Mutex::new(HttpPlcDirectoryTransport)),
    )
    .map_err(|source| DockerFailure::Run {
        context: "invalid PLC directory configuration",
        source: Box::new(source),
    })?;

    let addr = SocketAddr::from(([0, 0, 0, 0], settings.port));

    let signing_key =
        PdsSigningKey::from_bytes(settings.plc_secret).map_err(|source| DockerFailure::Run {
            context: "invalid PDS_PLC_SIGNING_KEY",
            source: Box::new(source),
        })?;
    let builder = PdsBuilder::new(settings.server_did.clone())
        .plc_signer(Arc::new(signing_key))
        .repository_key_port(Arc::new(repository_keys))
        .identity_resolver(Arc::new(Mutex::new(identity_resolver)))
        .plc_directory(Arc::new(plc_directory))
        .enable_firehose();
    let builder = apply_settings(settings, builder);
    let app = builder.build_file().map_err(|source| DockerFailure::Run {
        context: "failed to build PDS",
        source: Box::new(source),
    })?;

    let _ = writeln!(std::io::stderr().lock(), "PDS listening on {addr}");
    app.serve(addr, neco_atproto_pds::stderr_connection_failure_sink())
        .map_err(|source: PdsError| DockerFailure::Run {
            context: "failed to start PDS",
            source: Box::new(source),
        })?;

    Ok(())
}

fn run() -> Result<(), DockerFailure> {
    run_with(|key| std::env::var(key))
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(std::io::stderr().lock(), "error: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_admin_password_preserves_whitespace_and_rejects_only_empty() {
        assert_eq!(parse_admin_password(None), None);
        assert_eq!(parse_admin_password(Some("")), None);
        assert_eq!(parse_admin_password(Some("   ")), Some("   ".to_owned()));
        assert_eq!(
            parse_admin_password(Some("  secret-pass  ")),
            Some("  secret-pass  ".to_owned())
        );
    }

    #[test]
    fn parse_invite_code_required_accepts_only_exact_true_and_one() {
        assert!(!parse_invite_code_required(None));
        assert!(!parse_invite_code_required(Some("")));
        assert!(!parse_invite_code_required(Some("false")));
        assert!(!parse_invite_code_required(Some("0")));
        assert!(!parse_invite_code_required(Some("yes")));
        assert!(parse_invite_code_required(Some("true")));
        assert!(!parse_invite_code_required(Some("TRUE")));
        assert!(!parse_invite_code_required(Some(" True ")));
        assert!(parse_invite_code_required(Some("1")));
        assert!(!parse_invite_code_required(Some(" 1 ")));
    }

    #[test]
    fn settings_from_lookup_preserves_password_and_handles_missing_and_empty() {
        let base_lookup =
            |extra: &[(&str, &str)], key: &str| -> Result<String, std::env::VarError> {
                if let Some((_, value)) = extra.iter().find(|(k, _)| *k == key) {
                    return Ok((*value).to_owned());
                }
                match key {
                    "PDS_SERVER_DID" => Ok("did:web:pds.example.com".to_owned()),
                    "PDS_JWT_SECRET" => Ok("42".repeat(32)),
                    "PDS_DATA_DIR" => Ok("/tmp/pds".to_owned()),
                    "PDS_PLC_SIGNING_KEY" => Ok("43".repeat(32)),
                    "PDS_IDENTITY_RESOLVER_ENDPOINT" => Ok("http://127.0.0.1:4000".to_owned()),
                    "PDS_PLC_DIRECTORY_ENDPOINT" => Ok("http://127.0.0.1:4001".to_owned()),
                    _ => Err(std::env::VarError::NotPresent),
                }
            };

        let unset = settings_from_lookup(&|key| base_lookup(&[], key)).expect("unset settings");
        assert_eq!(unset.admin_password, None);
        assert!(!unset.invite_code_required);

        let empty_password = settings_from_lookup(&|key| {
            base_lookup(
                &[
                    ("PDS_ADMIN_PASSWORD", ""),
                    ("PDS_INVITE_CODE_REQUIRED", "TRUE"),
                ],
                key,
            )
        })
        .expect("empty password settings");
        assert_eq!(empty_password.admin_password, None);
        assert!(!empty_password.invite_code_required);

        let raw_password = settings_from_lookup(&|key| {
            base_lookup(
                &[
                    ("PDS_ADMIN_PASSWORD", "  secret-pass  "),
                    ("PDS_INVITE_CODE_REQUIRED", "1"),
                ],
                key,
            )
        })
        .expect("raw password settings");
        assert_eq!(
            raw_password.admin_password.as_deref(),
            Some("  secret-pass  ")
        );
        assert!(raw_password.invite_code_required);
    }

    #[test]
    fn docker_env_failure_keeps_var_source() {
        let failure =
            env_required("PDS_SERVER_DID", &|_| Err(std::env::VarError::NotPresent)).unwrap_err();
        assert_eq!(failure.key, "PDS_SERVER_DID");
        assert!(failure.to_string().contains("PDS_SERVER_DID"));
        let source = std::error::Error::source(&failure)
            .and_then(|err| err.downcast_ref::<std::env::VarError>());
        assert!(matches!(source, Some(std::env::VarError::NotPresent)));
    }

    #[test]
    fn docker_run_failure_keeps_parse_int_source() {
        let failure = run_with(|key| {
            if key == "PDS_PORT" {
                Ok("abc".to_owned())
            } else {
                Err(std::env::VarError::NotPresent)
            }
        })
        .unwrap_err();
        assert!(matches!(
            failure,
            DockerFailure::Run {
                context: "failed to parse PDS_PORT",
                ..
            }
        ));
        let source = std::error::Error::source(&failure)
            .and_then(|err| err.downcast_ref::<std::num::ParseIntError>());
        assert!(source.is_some());
    }

    #[test]
    fn docker_hex_failure_keeps_parse_int_source() {
        let hex = format!("g0{}", "00".repeat(31));
        let failure = parse_hex_secret("PDS_JWT_SECRET", &hex).unwrap_err();
        assert!(matches!(
            failure,
            DockerFailure::HexSecret {
                key: "PDS_JWT_SECRET",
                index: 0,
                ..
            }
        ));
        assert!(failure
            .to_string()
            .contains("failed to parse PDS_JWT_SECRET"));
        let source = std::error::Error::source(&failure)
            .and_then(|err| err.downcast_ref::<std::num::ParseIntError>());
        assert!(source.is_some());
    }
}
