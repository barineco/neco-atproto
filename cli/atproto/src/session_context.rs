use crate::{
    failure::{CliFailure, SessionFailure},
    identity,
    session_store::FileSessionStore,
};
use neco_atproto::{
    client::{ExecutionEvidence, SdkCause},
    credentials::{RefreshState, SessionCredential, StoredSession},
    oauth::{
        oauth_refresh,
        slot::{
            plan_pre_consume, plan_refresh_post, ConsumeOutcome, ConsumePurpose, ConsumeRejection,
            ExchangeDisposition, NoncePutOutcome, Occupant, RefreshConsumer, RefreshTokenState,
            RereadOccupant, SessionRevision, StoreWriteOutcome,
        },
        OAuthExecutionControl, OAuthHttpClient, OAuthNetwork, OAuthStoreFailure,
    },
    refresh_exchange::{ExchangeReport, RefreshExchange},
    Client, ExecutionContext, RouteRole, RouteSelection,
};
use std::time::Duration;

pub fn with_session_context<T>(
    store: &mut FileSessionStore,
    command: &'static str,
    network: OAuthNetwork,
    role: RouteRole,
    mut execute: impl FnMut(&mut ExecutionContext<'_>, &str) -> Result<T, CliFailure>,
) -> Result<T, CliFailure> {
    let mut state = (store, None::<SessionRevision>);
    execute_with_refresh(
        &mut state,
        |(store, last_revision)| {
            let record = store
                .active_session(command, network)
                .map_err(CliFailure::Session)?;
            *last_revision = Some(record.revision);
            let session = record.value;
            let endpoint = session.binding().resource().as_str();
            let did = session.binding().did().as_str();
            let route = RouteSelection::new(endpoint, role)
                .map_err(|failure| CliFailure::Session(SessionFailure::Route(failure)))?;
            match session.credential() {
                SessionCredential::Bearer(_) => {
                    let mut executor = identity::xrpc_executor(endpoint);
                    let mut context = ExecutionContext::bearer(route, &mut executor, &session)
                        .map_err(CliFailure::Sdk)?;
                    execute(&mut context, did)
                }
                SessionCredential::OAuthDpop(_) => {
                    let mut http = oauth_http(network).map_err(CliFailure::Session)?;
                    let mut context = ExecutionContext::oauth(
                        route,
                        &mut http,
                        *store,
                        OAuthExecutionControl::default(),
                    )
                    .map_err(CliFailure::Sdk)?;
                    execute(&mut context, did)
                }
            }
        },
        |(store, last_revision)| refresh_at(store, command, network, *last_revision),
        CliFailure::Session,
        access_token_expired,
    )
}

fn execute_with_refresh<S, T, E>(
    state: &mut S,
    mut execute: impl FnMut(&mut S) -> Result<T, E>,
    refresh: impl FnOnce(&mut S) -> Result<(), SessionFailure>,
    map_session: impl FnOnce(SessionFailure) -> E,
    expired: impl FnOnce(&E) -> bool,
) -> Result<T, E> {
    match execute(state) {
        Err(failure) => {
            if expired(&failure) {
                refresh(state).map_err(map_session)?;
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

#[cfg(test)]
pub(crate) fn refresh_exchange(
    store: &mut FileSessionStore,
    command: &'static str,
    network: OAuthNetwork,
) -> Result<ExchangeReport<StoredSession>, SessionFailure> {
    refresh_exchange_at(store, command, network, None)
}

pub(crate) fn refresh_exchange_at(
    store: &mut FileSessionStore,
    command: &'static str,
    network: OAuthNetwork,
    expected_revision: Option<SessionRevision>,
) -> Result<ExchangeReport<StoredSession>, SessionFailure> {
    refresh_exchange_with_executor(
        store,
        command,
        network,
        expected_revision,
        identity::xrpc_executor,
    )
}

pub(crate) fn refresh_exchange_with_executor<E: neco_atproto_xrpc::OperationExecutor>(
    store: &mut FileSessionStore,
    command: &'static str,
    network: OAuthNetwork,
    expected_revision: Option<SessionRevision>,
    make_executor: impl FnOnce(&str) -> E,
) -> Result<ExchangeReport<StoredSession>, SessionFailure> {
    let before = store.active_session(command, network)?;
    if let Some(expected) = expected_revision {
        if before.revision != expected {
            return match before.value.refresh_state() {
                RefreshState::Available(_) => Ok(ExchangeReport::NotChallenged(
                    RefreshExchange::Accepted(before.value),
                )),
                RefreshState::Consumed => Err(SessionFailure::RefreshConsumed {
                    command,
                    path: store.active_path(),
                }),
                RefreshState::Unavailable => Err(SessionFailure::MissingRefreshToken {
                    command,
                    path: store.active_path(),
                }),
            };
        }
    }
    let r_before = before.revision;
    let s_before = before.value;
    match s_before.credential() {
        SessionCredential::Bearer(_) => {
            let endpoint = s_before.binding().resource();
            let route = RouteSelection::new(endpoint.as_str(), RouteRole::PdsAccount)
                .map_err(SessionFailure::Route)?;
            let mut executor = make_executor(endpoint.as_str());
            let client = Client::new().map_err(SessionFailure::Refresh)?;

            let wait = store.lock_wait();
            let consume_result = store.consume(r_before, ConsumePurpose::Refresh, wait);
            let outcome = match consume_result {
                Ok(outcome) => outcome,
                Err(store_err) => {
                    let _decision = plan_pre_consume(
                        ConsumePurpose::Refresh,
                        RereadOccupant::Session {
                            same_revision: true,
                            refresh: RefreshTokenState::Available,
                        },
                        StoreWriteOutcome::from_result(&Err::<(), _>(store_err.clone())),
                    );
                    return Err(SessionFailure::Store(store_err));
                }
            };

            let grant = match outcome {
                ConsumeOutcome::Grant(grant) => {
                    let _decision = plan_pre_consume(
                        ConsumePurpose::Refresh,
                        RereadOccupant::Session {
                            same_revision: true,
                            refresh: RefreshTokenState::Available,
                        },
                        StoreWriteOutcome::Succeeded,
                    );
                    grant
                }
                ConsumeOutcome::AlreadyRefreshed(reread) => {
                    let _decision = plan_pre_consume(
                        ConsumePurpose::Refresh,
                        RereadOccupant::Session {
                            same_revision: false,
                            refresh: RefreshTokenState::Available,
                        },
                        StoreWriteOutcome::NotNeeded,
                    );
                    return Ok(ExchangeReport::NotChallenged(RefreshExchange::Accepted(
                        reread.value,
                    )));
                }
                ConsumeOutcome::Rejected(ConsumeRejection::MissingSession) => {
                    let _decision = plan_pre_consume(
                        ConsumePurpose::Refresh,
                        RereadOccupant::Vacant,
                        StoreWriteOutcome::NotNeeded,
                    );
                    return Err(SessionFailure::NotLoggedIn {
                        command,
                        path: store.active_path(),
                    });
                }
                ConsumeOutcome::Rejected(ConsumeRejection::RefreshConsumed) => {
                    let _decision = plan_pre_consume(
                        ConsumePurpose::Refresh,
                        RereadOccupant::Session {
                            same_revision: true,
                            refresh: RefreshTokenState::Consumed,
                        },
                        StoreWriteOutcome::NotNeeded,
                    );
                    return Err(SessionFailure::RefreshConsumed {
                        command,
                        path: store.active_path(),
                    });
                }
                ConsumeOutcome::Rejected(ConsumeRejection::MissingRefreshToken) => {
                    let _decision = plan_pre_consume(
                        ConsumePurpose::Refresh,
                        RereadOccupant::Session {
                            same_revision: true,
                            refresh: RefreshTokenState::Unavailable,
                        },
                        StoreWriteOutcome::NotNeeded,
                    );
                    return Err(SessionFailure::MissingRefreshToken {
                        command,
                        path: store.active_path(),
                    });
                }
                ConsumeOutcome::Rejected(ConsumeRejection::Superseded { expected, found }) => {
                    return Err(SessionFailure::Store(OAuthStoreFailure::superseded(
                        expected, found,
                    )));
                }
                ConsumeOutcome::Cleared(rev) => {
                    return Err(SessionFailure::Store(OAuthStoreFailure::superseded(
                        r_before, rev,
                    )));
                }
            };

            let mut transport = neco_atproto::refresh_exchange::ExecutorTransport(&mut executor);
            let exchange = client.refresh_session_exchange(route, &mut transport, &s_before);
            let disposition = ExchangeDisposition::from_exchange(&exchange);
            match disposition {
                ExchangeDisposition::NotSent => {
                    let write_res = grant.restore(store);
                    let _decision = plan_refresh_post(
                        disposition,
                        StoreWriteOutcome::from_result(&write_res),
                        NoncePutOutcome::NoneOrOk,
                    );
                    write_res.map_err(SessionFailure::Store)?;
                    Ok(ExchangeReport::NotChallenged(exchange))
                }
                ExchangeDisposition::Accepted => {
                    if let RefreshExchange::Accepted(replacement) = &exchange {
                        let write_res =
                            grant.complete(store, Occupant::Session(replacement.clone()));
                        let _decision = plan_refresh_post(
                            disposition,
                            StoreWriteOutcome::from_result(&write_res),
                            NoncePutOutcome::NoneOrOk,
                        );
                        write_res.map_err(SessionFailure::Store)?;
                    }
                    Ok(ExchangeReport::NotChallenged(exchange))
                }
                ExchangeDisposition::Rejected | ExchangeDisposition::Unknown(_) => {
                    drop(grant);
                    let _decision = plan_refresh_post(
                        disposition,
                        StoreWriteOutcome::NotNeeded,
                        NoncePutOutcome::NoneOrOk,
                    );
                    Ok(ExchangeReport::NotChallenged(exchange))
                }
            }
        }
        SessionCredential::OAuthDpop(_) => oauth_refresh(
            &mut oauth_http(network)?,
            store,
            OAuthExecutionControl::default(),
        )
        .map_err(SessionFailure::OAuthRefresh),
    }
}

pub(crate) fn refresh_outcome(report: ExchangeReport<StoredSession>) -> Result<(), SessionFailure> {
    match report {
        ExchangeReport::NotChallenged(RefreshExchange::Accepted(_))
        | ExchangeReport::Retried(RefreshExchange::Accepted(_)) => Ok(()),
        ExchangeReport::NotChallenged(RefreshExchange::NotSent(failure))
        | ExchangeReport::Retried(RefreshExchange::NotSent(failure)) => {
            Err(SessionFailure::RefreshNotSent(failure))
        }
        ExchangeReport::NotChallenged(RefreshExchange::Rejected(rejection))
        | ExchangeReport::Retried(RefreshExchange::Rejected(rejection)) => {
            Err(SessionFailure::RefreshRejected(rejection))
        }
        ExchangeReport::NotChallenged(RefreshExchange::Unknown(failure))
        | ExchangeReport::Retried(RefreshExchange::Unknown(failure)) => {
            Err(SessionFailure::RefreshUnknown(failure))
        }
        ExchangeReport::ChallengedAgain(observation) => {
            Err(SessionFailure::RefreshChallenged(observation))
        }
    }
}

#[cfg(test)]
pub(crate) fn refresh(
    store: &mut FileSessionStore,
    command: &'static str,
    network: OAuthNetwork,
) -> Result<(), SessionFailure> {
    refresh_outcome(refresh_exchange(store, command, network)?)
}

pub(crate) fn refresh_at(
    store: &mut FileSessionStore,
    command: &'static str,
    network: OAuthNetwork,
    expected_revision: Option<SessionRevision>,
) -> Result<(), SessionFailure> {
    refresh_outcome(refresh_exchange_at(
        store,
        command,
        network,
        expected_revision,
    )?)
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
            let Some(part) = value.get(start..index) else {
                return false;
            };
            parts.push(part);
            start = index + 1;
        }
    }
    if quoted || escaped {
        return false;
    }
    let Some(part) = value.get(start..) else {
        return false;
    };
    parts.push(part);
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
        let Some((token, rest)) = part.split_at_checked(token_end) else {
            return false;
        };
        let rest = rest.trim_ascii_start();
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
        let Some((name_raw, after_eq)) = parameter.split_at_checked(equal) else {
            return false;
        };
        let name = name_raw.trim_ascii();
        let Some((_, value_raw)) = after_eq.split_first() else {
            return false;
        };
        let value = value_raw.trim_ascii();
        if name.is_empty() || !name.iter().all(|byte| auth_token(*byte)) {
            return false;
        }
        let decoded = if let Some(inner) = value
            .strip_prefix(b"\"")
            .and_then(|rest| rest.strip_suffix(b"\""))
        {
            let mut decoded = Vec::new();
            let mut escaped = false;
            for byte in inner {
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
    use crate::failure::CliSessionFailureKind;
    use neco_atproto::{
        credentials::RefreshState,
        oauth::{slot::SessionRevision, OAuthSessionStore},
        sdk,
    };
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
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

    fn map_session_failure(failure: SessionFailure) -> OAuthTestFailure {
        OAuthTestFailure::Session(CliFailure::Session(failure))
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
                map_session_failure,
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
                        neco_atproto::HttpUrl::parse("http://localhost").unwrap(),
                        "".into(),
                        None,
                    )
                    .unwrap_err(),
                ))
            },
            map_session_failure,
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
            CliFailure::Session,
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
            CliFailure::Session,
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
                neco_atproto::HttpUrl::parse(&endpoint).unwrap(),
                "old-access".into(),
                Some("old-refresh".into()),
            )
            .unwrap();
            store
                .replace_active(SessionRevision::ABSENT, Occupant::Session(session))
                .unwrap();
            let result = with_session_context(
                &mut store,
                "session-context-test",
                OAuthNetwork::Development,
                RouteRole::PdsAccount,
                |context, _| {
                    Ok(
                        sdk::get_session(&Client::new().map_err(CliFailure::Sdk)?, context)
                            .map_err(CliFailure::Sdk)?
                            .output,
                    )
                },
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
            let raw = std::fs::read(store.active_path()).unwrap();
            let saved: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(saved["session"]["credential"]["access"], "new-access");
            assert_eq!(
                saved["session"]["credential"]["refresh"]["token"],
                "new-refresh"
            );
        }
    }

    #[test]
    fn consumed_before_send() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().to_owned());
        let active_path = store.active_path();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let session = StoredSession::bearer(
            neco_atproto_core::Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            neco_atproto::HttpUrl::parse(&endpoint).unwrap(),
            "old-access".into(),
            Some("old-refresh".into()),
        )
        .unwrap();
        store
            .replace_active(SessionRevision::ABSENT, Occupant::Session(session))
            .unwrap();

        let observed_state = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _req = read_request(&mut stream);
            let on_disk: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&active_path).unwrap()).unwrap();
            let state = on_disk["session"]["credential"]["refresh"]["state"]
                .as_str()
                .unwrap()
                .to_owned();
            let body = r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"new-access","refreshJwt":"new-refresh"}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            state
        });

        refresh(&mut store, "test", OAuthNetwork::Development).unwrap();
        assert_eq!(observed_state.join().unwrap(), "Consumed");
        let after = store
            .active_session("test", OAuthNetwork::Development)
            .unwrap();
        assert!(matches!(
            after.value.refresh_state(),
            RefreshState::Available(_)
        ));
    }

    #[test]
    fn failed_send_after_consume_keeps_consumed() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().to_owned());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let session = StoredSession::bearer(
            neco_atproto_core::Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            neco_atproto::HttpUrl::parse(&endpoint).unwrap(),
            "old-access".into(),
            Some("old-refresh".into()),
        )
        .unwrap();
        let r0 = store
            .replace_active(SessionRevision::ABSENT, Occupant::Session(session))
            .unwrap();

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _req = read_request(&mut stream);
            hits_clone.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        });

        let err = refresh(&mut store, "test", OAuthNetwork::Development).unwrap_err();
        server.join().unwrap();
        assert_eq!(err.kind(), Some(CliSessionFailureKind::Transport));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let after = store
            .active_session("test", OAuthNetwork::Development)
            .unwrap();
        assert_eq!(after.revision, r0.next().unwrap());
        assert_eq!(after.value.refresh_state(), &RefreshState::Consumed);

        let err2 = refresh(&mut store, "test", OAuthNetwork::Development).unwrap_err();
        assert_eq!(err2.kind(), Some(CliSessionFailureKind::RefreshConsumed));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
}
