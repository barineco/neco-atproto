use crate::{
    failure::{CliFailure, SessionFailure},
    identity,
    login::field,
    session_store::FileSessionStore,
};
use neco_atproto::{
    client::{ExecutionEvidence, SdkCause},
    credentials::{SessionCredential, StoredSession},
    oauth::{
        oauth_refresh, OAuthExecutionControl, OAuthHttpClient, OAuthNetwork, OAuthSessionStore,
    },
    sdk, Client, ExecutionContext, RouteRole, RouteSelection, SessionTokenPurpose,
};
use std::time::Duration;

pub fn with_session_context<T>(
    store: &mut FileSessionStore,
    command: &'static str,
    network: OAuthNetwork,
    role: RouteRole,
    mut execute: impl FnMut(&mut ExecutionContext<'_>, &str) -> Result<T, CliFailure>,
) -> Result<T, CliFailure> {
    execute_with_refresh(
        store,
        |store| {
            let session = store.active_session(command, network)?;
            let endpoint = session.binding().resource().as_str();
            let did = session.binding().did().as_str();
            let route = RouteSelection::new(endpoint, role).map_err(SessionFailure::Route)?;
            match session.credential() {
                SessionCredential::Bearer(_) => {
                    let mut executor = identity::xrpc_executor(endpoint);
                    let mut context = ExecutionContext::bearer(
                        route,
                        &mut executor,
                        &session,
                        SessionTokenPurpose::Access,
                    )?;
                    execute(&mut context, did)
                }
                SessionCredential::OAuthDpop(_) => {
                    let mut http = oauth_http(network)?;
                    let mut context = ExecutionContext::oauth(
                        route,
                        &mut http,
                        store,
                        OAuthExecutionControl::default(),
                    )?;
                    execute(&mut context, did)
                }
            }
        },
        |store| refresh(store, command, network),
        access_token_expired,
    )
}

fn execute_with_refresh<S, T, E: From<SessionFailure>>(
    state: &mut S,
    mut execute: impl FnMut(&mut S) -> Result<T, E>,
    refresh: impl FnOnce(&mut S) -> Result<(), SessionFailure>,
    expired: impl FnOnce(&E) -> bool,
) -> Result<T, E> {
    match execute(state) {
        Err(failure) => {
            if expired(&failure) {
                refresh(state).map_err(E::from)?;
                execute(state)
            } else {
                Err(failure)
            }
        }
        result => result,
    }
}

fn oauth_http(network: OAuthNetwork) -> Result<OAuthHttpClient, SessionFailure> {
    OAuthHttpClient::new(
        network,
        neco_atproto::xrpc_http_configuration(),
        Duration::from_secs(30),
    )
    .map_err(SessionFailure::Credential)
}

pub(crate) fn refresh(
    store: &mut FileSessionStore,
    command: &'static str,
    network: OAuthNetwork,
) -> Result<(), SessionFailure> {
    let session = store.active_session(command, network)?;
    match session.credential() {
        SessionCredential::Bearer(_) => {
            let endpoint = session.binding().resource();
            let route = RouteSelection::new(endpoint.as_str(), RouteRole::PdsAccount)
                .map_err(SessionFailure::Route)?;
            let mut executor = identity::xrpc_executor(endpoint.as_str());
            let mut context = ExecutionContext::bearer(
                route,
                &mut executor,
                &session,
                SessionTokenPurpose::Refresh,
            )
            .map_err(SessionFailure::Refresh)?;
            let response = sdk::refresh_session(
                &Client::new().map_err(SessionFailure::Refresh)?,
                &mut context,
            )
            .map_err(SessionFailure::Refresh)?
            .output;
            let access = field(response.accessJwt, "accessJwt")?;
            let refresh = field(response.refreshJwt, "refreshJwt")?;
            let replacement = StoredSession::bearer(
                session.binding().did().clone(),
                endpoint.clone(),
                access,
                Some(refresh),
            )
            .map_err(SessionFailure::Credential)?;
            let bytes = replacement.encode().map_err(SessionFailure::Credential)?;
            store
                .save(&replacement.store_key(), &bytes)
                .map_err(SessionFailure::Store)?;
        }
        SessionCredential::OAuthDpop(_) => {
            oauth_refresh(
                &mut oauth_http(network)?,
                store,
                OAuthExecutionControl::default(),
            )
            .map_err(SessionFailure::OAuthRefresh)?;
        }
    }
    Ok(())
}

fn access_token_expired(failure: &CliFailure) -> bool {
    match failure {
        CliFailure::Sdk(failure) => sdk_token_expired(failure),
        _ => false,
    }
}

pub(crate) fn sdk_token_expired(failure: &neco_atproto::client::SdkFailure) -> bool {
    match failure.cause() {
        SdkCause::Xrpc(cause)
            if cause
                .remote_error()
                .is_some_and(|(name, _)| name == "ExpiredToken") =>
        {
            true
        }
        _ => match failure.observation() {
            Some(ExecutionEvidence::OAuth(response)) => {
                oauth_token_expired(response.status, &response.headers)
            }
            _ => false,
        },
    }
}

fn oauth_token_expired(status: u16, headers: &[(String, Vec<u8>)]) -> bool {
    status == 401
        && headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("WWW-Authenticate") && dpop_invalid_token(value)
        })
}

fn dpop_invalid_token(value: &[u8]) -> bool {
    let mut parts = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (index, byte) in value.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && *byte == b'\\' {
            escaped = true;
        } else if *byte == b'"' {
            quoted = !quoted;
        } else if !quoted && *byte == b',' {
            parts.push(&value[start..index]);
            start = index + 1;
        }
    }
    if quoted || escaped {
        return false;
    }
    parts.push(&value[start..]);
    let mut dpop = false;
    let mut found = false;
    for part in parts {
        let part = part.trim_ascii();
        let token_end = part
            .iter()
            .position(|byte| !auth_token(*byte))
            .unwrap_or(part.len());
        if token_end == 0 {
            return false;
        }
        let token = &part[..token_end];
        let rest = part[token_end..].trim_ascii_start();
        let parameter = if rest.starts_with(b"=") {
            part
        } else {
            dpop = token.eq_ignore_ascii_case(b"DPoP");
            rest
        };
        if parameter.is_empty() {
            continue;
        }
        let Some(equal) = parameter.iter().position(|byte| *byte == b'=') else {
            continue;
        };
        let name = parameter[..equal].trim_ascii();
        let value = parameter[equal + 1..].trim_ascii();
        if name.is_empty() || !name.iter().all(|byte| auth_token(*byte)) {
            return false;
        }
        let decoded = if value.starts_with(b"\"") && value.ends_with(b"\"") && value.len() >= 2 {
            let mut decoded = Vec::new();
            let mut escaped = false;
            for byte in &value[1..value.len() - 1] {
                if escaped {
                    decoded.push(*byte);
                    escaped = false;
                } else if *byte == b'\\' {
                    escaped = true;
                } else if *byte == b'"' || *byte < 0x20 || *byte == 0x7f {
                    return false;
                } else {
                    decoded.push(*byte);
                }
            }
            if escaped {
                return false;
            }
            decoded
        } else if !value.is_empty() && value.iter().all(|byte| auth_token(*byte)) {
            value.to_vec()
        } else {
            return false;
        };
        found |= dpop && name.eq_ignore_ascii_case(b"error") && decoded == b"invalid_token";
    }
    found
}

fn auth_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    fn headers(value: &str) -> Vec<(String, Vec<u8>)> {
        vec![("www-authenticate".into(), value.as_bytes().to_vec())]
    }

    #[test]
    fn oauth_expiration_requires_401_and_the_dpop_invalid_token_error() {
        for value in [
            "DPoP error=\"invalid_token\"",
            "dpop realm=\"a,b\", ERROR = invalid_token",
            "Bearer error=\"other\", DPoP error=\"invalid_token\"",
            "DPoP error=\"invalid_token\", Bearer realm=\"other\"",
        ] {
            assert!(oauth_token_expired(401, &headers(value)), "{value}");
            for status in [200, 400, 403, 500] {
                assert!(!oauth_token_expired(status, &headers(value)));
            }
        }
        for value in [
            "DPoP error=\"use_dpop_nonce\"",
            "Bearer error=\"invalid_token\"",
            "DPoP realm=\"error=invalid_token\"",
            "DPoP error=\"other\", Bearer error=\"invalid_token\"",
            "DPoP error=\"invalid_token",
            "DPoP error=\"invalid_token\"junk",
            "",
        ] {
            assert!(!oauth_token_expired(401, &headers(value)), "{value}");
        }
        assert!(!oauth_token_expired(401, &[]));
        assert!(!oauth_token_expired(
            401,
            &[("other".into(), b"DPoP error=invalid_token".to_vec())]
        ));
    }

    enum OAuthTestFailure {
        Response(u16, Vec<(String, Vec<u8>)>),
        Session(CliFailure),
    }

    impl From<SessionFailure> for OAuthTestFailure {
        fn from(failure: SessionFailure) -> Self {
            Self::Session(failure.into())
        }
    }

    fn oauth_test_expired(failure: &OAuthTestFailure) -> bool {
        match failure {
            OAuthTestFailure::Response(status, headers) => oauth_token_expired(*status, headers),
            OAuthTestFailure::Session(failure) => access_token_expired(failure),
        }
    }

    #[test]
    fn oauth_refresh_runs_once_and_retries_the_operation_once() {
        for retry_succeeds in [true, false] {
            let mut state = (0, 0);
            let result = execute_with_refresh(
                &mut state,
                |state| {
                    state.0 += 1;
                    if state.0 == 2 && retry_succeeds {
                        Ok(42)
                    } else {
                        Err(OAuthTestFailure::Response(
                            401,
                            headers("DPoP error=\"invalid_token\""),
                        ))
                    }
                },
                |state| {
                    state.1 += 1;
                    Ok(())
                },
                oauth_test_expired,
            );
            assert_eq!(state, (2, 1));
            assert_eq!(result.is_ok(), retry_succeeds);
            if let Ok(value) = result {
                assert_eq!(value, 42);
            }
        }
    }

    #[test]
    fn oauth_refresh_failure_preserves_session_failure_and_stops_before_retry() {
        let mut state = (0, 0);
        let result = execute_with_refresh(
            &mut state,
            |state| {
                state.0 += 1;
                Err::<(), _>(OAuthTestFailure::Response(
                    401,
                    headers("DPoP error=\"invalid_token\""),
                ))
            },
            |state| {
                state.1 += 1;
                Err(SessionFailure::OAuthRefresh(
                    StoredSession::bearer(
                        neco_atproto_core::Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
                        url::Url::parse("http://localhost").unwrap(),
                        "".into(),
                        None,
                    )
                    .unwrap_err(),
                ))
            },
            oauth_test_expired,
        );
        assert_eq!(state, (1, 1));
        match result {
            Err(OAuthTestFailure::Session(CliFailure::Session(
                failure @ SessionFailure::OAuthRefresh(_),
            ))) => {
                assert!(failure.to_string().contains("log in again"));
            }
            _ => panic!("expected a session failure from refresh"),
        }
    }

    #[test]
    fn successful_and_unrelated_failed_operations_skip_refresh() {
        let mut calls = 0;
        let result = execute_with_refresh(
            &mut calls,
            |_| Ok::<_, CliFailure>(7),
            |calls| {
                *calls += 1;
                Ok(())
            },
            |_| true,
        );
        assert!(matches!(result, Ok(7)));
        let result = execute_with_refresh(
            &mut calls,
            |_| {
                Err::<(), _>(CliFailure::Session(SessionFailure::NotLoggedIn {
                    command: "whoami",
                    path: "active.json".into(),
                }))
            },
            |calls| {
                *calls += 1;
                Ok(())
            },
            |_| false,
        );
        assert!(matches!(
            result,
            Err(CliFailure::Session(SessionFailure::NotLoggedIn { .. }))
        ));
        assert_eq!(calls, 0);
    }

    fn read_request(stream: &mut std::net::TcpStream) -> String {
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            bytes.push(byte[0]);
        }
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn bearer_expiration_refreshes_persists_and_retries_only_once() {
        for retry_succeeds in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let server = thread::spawn(move || {
                let mut requests = Vec::new();
                for index in 0..3 {
                    let (mut stream, _) = listener.accept().unwrap();
                    requests.push(read_request(&mut stream));
                    let (status, body) = match index {
                        1 => (
                            200,
                            r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"new-access","refreshJwt":"new-refresh","active":true}"#,
                        ),
                        2 if retry_succeeds => (
                            200,
                            r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","active":true}"#,
                        ),
                        _ => (
                            400,
                            r#"{"error":"ExpiredToken","message":"expired access token"}"#,
                        ),
                    };
                    write!(stream, "HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
                }
                requests
            });
            let directory = tempfile::tempdir().unwrap();
            let mut store = FileSessionStore::new(directory.path().to_owned());
            let session = StoredSession::bearer(
                neco_atproto_core::Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
                url::Url::parse(&endpoint).unwrap(),
                "old-access".into(),
                Some("old-refresh".into()),
            )
            .unwrap();
            store
                .save(&session.store_key(), &session.encode().unwrap())
                .unwrap();
            let result = with_session_context(
                &mut store,
                "session-context-test",
                OAuthNetwork::Development,
                RouteRole::PdsAccount,
                |context, _| Ok(sdk::get_session(&Client::new()?, context)?.output),
            );
            assert_eq!(result.is_ok(), retry_succeeds, "{result:?}");
            if let Err(failure) = result {
                assert!(access_token_expired(&failure));
            }
            let requests = server.join().unwrap();
            assert!(requests[0].starts_with("GET /xrpc/com.atproto.server.getSession "));
            assert!(requests[0]
                .to_ascii_lowercase()
                .contains("authorization: bearer old-access\r\n"));
            assert!(requests[1].starts_with("POST /xrpc/com.atproto.server.refreshSession "));
            assert!(requests[1]
                .to_ascii_lowercase()
                .contains("authorization: bearer old-refresh\r\n"));
            assert!(requests[2].starts_with("GET /xrpc/com.atproto.server.getSession "));
            assert!(requests[2]
                .to_ascii_lowercase()
                .contains("authorization: bearer new-access\r\n"));
            let bytes = store.load_active().unwrap().unwrap();
            let saved: serde_json::Value = serde_json::from_slice(bytes.as_bytes()).unwrap();
            assert_eq!(saved["credential"]["access"], "new-access");
            assert_eq!(saved["credential"]["refresh"], "new-refresh");
        }
    }
}
