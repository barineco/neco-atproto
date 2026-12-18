use crate::{
    browser, environment,
    failure::{CliFailure, SessionFailure},
    identity, oauth_callback,
    session_store::FileSessionStore,
};
use neco_atproto::oauth::{
    oauth_abandon, oauth_begin, oauth_complete, OAuthClient, OAuthExecutionControl,
    OAuthHttpClient, OAuthLoginSubject, OAuthPendingHandle,
};
use neco_atproto::HttpUrl;
use neco_atproto_core::Handle;
use std::{
    io::{self, Write},
    net::TcpListener,
    path::PathBuf,
    time::Duration,
};

pub fn execute(handle: &str, no_browser: bool) -> Result<String, CliFailure> {
    Handle::new(handle).map_err(|error| {
        CliFailure::Usage(
            crate::command::usage(
                "login",
                "handle must contain at least two dot-separated labels, use only letters, digits, and hyphens, and have no leading or trailing hyphens",
            )
            .with_source(error),
        )
    })?;
    let network = environment::configured()?.1;
    let identity = identity::resolve(handle)?;
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|failure| CliFailure::Io {
        operation: "bind OAuth callback listener",
        target: PathBuf::from("127.0.0.1:0"),
        kind: failure.kind(),
    })?;
    let address = listener.local_addr().map_err(|failure| CliFailure::Io {
        operation: "read OAuth callback listener address",
        target: PathBuf::from("127.0.0.1:0"),
        kind: failure.kind(),
    })?;
    let callback = HttpUrl::parse(&format!("http://127.0.0.1:{}/callback", address.port()))
        .map_err(|failure| {
            let detail = failure.to_string();
            CliFailure::Usage(
                crate::failure::UsageFailure::new("login", detail).with_source(failure),
            )
        })?;
    let client = OAuthClient::loopback(callback, ["atproto".into(), "transition:generic".into()])
        .map_err(|failure| CliFailure::Session(SessionFailure::Credential(failure)))?;
    let mut http = OAuthHttpClient::new(
        network,
        neco_atproto::xrpc_http_configuration(),
        Duration::from_secs(30),
    )
    .map_err(|failure| CliFailure::Session(SessionFailure::Credential(failure)))?;
    let mut store = FileSessionStore::from_environment()?;
    let authorization = oauth_begin(
        &mut http,
        &mut store,
        OAuthLoginSubject {
            identity,
            login_hint: handle.into(),
        },
        client,
        OAuthExecutionControl::default(),
    )
    .map_err(|failure| CliFailure::Session(SessionFailure::Credential(failure)))?;
    let mut stdout = io::stdout().lock();
    writeln!(
        stdout,
        "authorization_url={}",
        authorization.authorization_url
    )
    .and_then(|_| stdout.flush())
    .map_err(|failure| CliFailure::Io {
        operation: "display OAuth authorization URL",
        target: PathBuf::from("stdout"),
        kind: failure.kind(),
    })?;
    drop(stdout);
    if !no_browser {
        browser::launch(
            browser::command_for_os(std::env::consts::OS),
            authorization.authorization_url.as_str(),
            &mut io::stderr().lock(),
        )
        .map_err(|failure| CliFailure::Io {
            operation: "display browser launch failure",
            target: PathBuf::from("stderr"),
            kind: failure.kind(),
        })?;
    }
    let query = wait_for_callback(
        &listener,
        Duration::from_secs(300),
        &mut store,
        &authorization.pending,
    )?;
    let session = match oauth_complete(
        &mut http,
        &mut store,
        &authorization.pending,
        &query,
        OAuthExecutionControl::default(),
    ) {
        Ok(session) => session,
        Err(failure) => {
            return Err(CliFailure::Session(SessionFailure::Credential(failure)));
        }
    };
    Ok(format!(
        "logged in did={}\n",
        session.binding().did().as_str()
    ))
}

fn wait_for_callback(
    listener: &TcpListener,
    timeout: Duration,
    store: &mut FileSessionStore,
    pending: &OAuthPendingHandle,
) -> Result<String, CliFailure> {
    match oauth_callback::wait(listener, timeout) {
        Ok(query) => Ok(query),
        Err(failure) => {
            oauth_abandon(store, pending)
                .map_err(|error| CliFailure::Session(SessionFailure::Credential(error)))?;
            Err(failure)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto::oauth::{OAuthNetwork, OAuthSessionStore};
    use neco_atproto_identity::{
        fixture::FixtureIdentityTransport, IdentityResolver, ResolutionEnvironment,
        ResolutionObservation, ResolvingIdentity, SourceKind,
    };
    use std::{collections::BTreeMap, io::Read, thread};

    #[test]
    fn callback_timeout_removes_file_session_store_pending() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://127.0.0.1:{}", server.local_addr().unwrap().port());
        let resource = serde_json::json!({
            "resource": origin,
            "authorization_servers": [origin]
        });
        let authority = serde_json::json!({
            "issuer": origin,
            "authorization_endpoint": format!("{origin}/authorize"),
            "token_endpoint": format!("{origin}/token"),
            "pushed_authorization_request_endpoint": format!("{origin}/par"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
            "scopes_supported": ["atproto"],
            "authorization_response_iss_parameter_supported": true,
            "require_pushed_authorization_requests": true,
            "client_id_metadata_document_supported": true,
            "dpop_signing_alg_values_supported": ["ES256"]
        });
        let server = thread::spawn(move || {
            for (path, status, body) in [
                ("/.well-known/oauth-protected-resource", "200 OK", resource),
                (
                    "/.well-known/oauth-authorization-server",
                    "200 OK",
                    authority,
                ),
                (
                    "/par",
                    "201 Created",
                    serde_json::json!({
                        "request_uri": "urn:ietf:params:oauth:request_uri:timeout-test",
                        "expires_in": 600
                    }),
                ),
            ] {
                let (mut stream, _) = server.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    headers.push(byte[0]);
                }
                let headers = String::from_utf8(headers).unwrap();
                assert_eq!(
                    headers.lines().next().unwrap().split_whitespace().nth(1),
                    Some(path)
                );
                let length = headers
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                stream.read_exact(&mut vec![0; length]).unwrap();
                let body = body.to_string();
                write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nDPoP-Nonce: timeout-test-nonce\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let did = neco_atproto_core::Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap();
        let document = serde_json::json!({
            "id": did.as_str(),
            "service": [{
                "id": format!("{}#atproto_pds", did.as_str()),
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": origin
            }]
        });
        let observations = BTreeMap::from([(
            did.as_str().into(),
            Ok(ResolutionObservation::new(
                "resolve",
                "local-test",
                serde_json::to_vec(&document).unwrap(),
                SourceKind::Fixture,
            )),
        )]);
        let mut resolver = ResolvingIdentity::new(
            FixtureIdentityTransport::new(BTreeMap::new(), observations),
            ResolutionEnvironment::Development,
        );
        let identity = resolver
            .resolve_identity(&neco_atproto_core::AtIdentifier::Did(did))
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = OAuthClient::loopback(
            HttpUrl::parse(&format!(
                "http://127.0.0.1:{}/callback",
                listener.local_addr().unwrap().port()
            ))
            .unwrap(),
            ["atproto".into()],
        )
        .unwrap();
        let mut http = OAuthHttpClient::new(
            OAuthNetwork::Development,
            neco_atproto::xrpc_http_configuration(),
            Duration::from_secs(5),
        )
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().to_owned());
        let authorization = oauth_begin(
            &mut http,
            &mut store,
            OAuthLoginSubject {
                identity,
                login_hint: "account.test".into(),
            },
            client,
            OAuthExecutionControl::default(),
        )
        .unwrap();
        server.join().unwrap();
        assert!(store
            .load(authorization.pending.store_key())
            .unwrap()
            .is_some());
        let timeout = Duration::from_millis(20);
        let failure =
            wait_for_callback(&listener, timeout, &mut store, &authorization.pending).unwrap_err();
        assert!(
            matches!(failure, CliFailure::Session(SessionFailure::OAuthCallbackTimeout { timeout: observed }) if observed == timeout)
        );
        assert!(failure
            .to_string()
            .contains("OAuth callback wait exceeded 0.02 seconds"));
        assert!(store
            .load(authorization.pending.store_key())
            .unwrap()
            .is_none());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }
}
