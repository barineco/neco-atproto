use crate::{
    failure::{CliFailure, SessionFailure},
    identity,
    session_store::FileSessionStore,
};
use neco_atproto::{
    credentials::StoredSession,
    lexicon::com_atproto_server_createSession__defs_main_input_schema,
    oauth::{slot::Occupant, OAuthSessionStore},
    sdk, Client, ExecutionContext, RouteRole, RouteSelection,
};
use neco_atproto_cli_interaction::{read_hidden_secret, InputEvent, InputFailure, ReplContext};
use neco_atproto_core::Did;
use neco_atproto_identity::{IdentityFailure, IdentityFailureKind};

pub fn execute(identifier: &str) -> Result<String, CliFailure> {
    execute_with_reader(identifier, || read_hidden_secret("App password: "))
}

pub fn execute_in_repl(identifier: &str, repl: &mut ReplContext) -> Result<String, CliFailure> {
    execute_with_reader(identifier, || repl.read_hidden_secret("App password: "))
}

fn execute_with_reader(
    identifier: &str,
    read_secret: impl FnOnce() -> Result<InputEvent, InputFailure>,
) -> Result<String, CliFailure> {
    let identity = identity::resolve(identifier)?;
    let endpoint = identity::pds_endpoint(&identity).map_err(CliFailure::Identity)?;
    let mut store = FileSessionStore::from_environment()?;
    execute_with_store_and_endpoint(&mut store, identifier, endpoint, read_secret)
}

fn execute_with_store_and_endpoint(
    store: &mut FileSessionStore,
    identifier: &str,
    endpoint: &str,
    read_secret: impl FnOnce() -> Result<InputEvent, InputFailure>,
) -> Result<String, CliFailure> {
    let route = RouteSelection::new(endpoint, RouteRole::PdsAccount)
        .map_err(|failure| CliFailure::Session(SessionFailure::Route(failure)))?;
    let origin =
        neco_atproto::HttpUrl::parse(route.origin().as_url().as_str()).map_err(|failure| {
            CliFailure::Usage(
                crate::failure::UsageFailure::new("login", failure.to_string())
                    .with_source(failure),
            )
        })?;
    let password = match read_secret()
        .map_err(|failure| CliFailure::Session(SessionFailure::Input(failure)))?
    {
        InputEvent::Value(password) => password,
        InputEvent::Interrupted => return Err(CliFailure::Session(SessionFailure::Interrupted)),
        InputEvent::EndOfInput => return Err(CliFailure::Session(SessionFailure::EndOfInput)),
    };
    let mut executor = identity::xrpc_executor(origin.as_str());
    let mut context = ExecutionContext::anonymous(route, &mut executor).map_err(CliFailure::Sdk)?;
    let rev = store
        .read_active_record(None)
        .map_err(CliFailure::Session)?
        .revision;
    let response = sdk::create_session(
        &Client::new().map_err(CliFailure::Sdk)?,
        &mut context,
        com_atproto_server_createSession__defs_main_input_schema {
            allowTakendown: None,
            authFactorToken: None,
            identifier: identifier.to_owned(),
            password,
            extras: Vec::new(),
        },
    )
    .map_err(CliFailure::Sdk)?
    .output;
    let did = Did::new(&response.did).map_err(|failure| {
        CliFailure::Identity(
            IdentityFailure::new(
                IdentityFailureKind::MalformedResponse,
                "create_session",
                origin.as_str(),
                "did",
                "invalid session DID",
            )
            .with_source(failure),
        )
    })?;
    let session = StoredSession::bearer(did, origin, response.accessJwt, Some(response.refreshJwt))
        .map_err(|failure| CliFailure::Session(SessionFailure::Credential(failure)))?;
    store
        .replace_active(rev, Occupant::Session(session.clone()))
        .map_err(|cause| {
            CliFailure::Session(SessionFailure::LoginWriteFailed {
                session: Box::new(session.clone()),
                cause,
            })
        })?;
    Ok(format!(
        "logged in did={}\n",
        session.binding().did().as_str()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failure::CliSessionFailureKind;
    use neco_atproto::oauth::slot::SessionRevision;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
        time::Duration,
    };

    #[test]
    fn login_reads_revision_before_send_and_preserves_session_on_write_failure() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().to_owned());
        let prior = StoredSession::bearer(
            Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            neco_atproto::HttpUrl::parse("http://127.0.0.1:2583").unwrap(),
            "prior-access".into(),
            Some("prior-refresh".into()),
        )
        .unwrap();
        let r1 = store
            .replace_active(SessionRevision::ABSENT, Occupant::Session(prior))
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let dir_for_thread = directory.path().to_owned();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                req.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&req);
            let len = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            if len > 0 {
                stream.read_exact(&mut vec![0u8; len]).unwrap();
            }
            let mut concurrent = FileSessionStore::new(dir_for_thread);
            let next = StoredSession::bearer(
                Did::new("did:plc:bbbbbbbbbbbbbbbbbbbbbbbb").unwrap(),
                neco_atproto::HttpUrl::parse("http://127.0.0.1:2583").unwrap(),
                "other-access".into(),
                Some("other-refresh".into()),
            )
            .unwrap();
            concurrent
                .replace_active(r1, Occupant::Session(next))
                .unwrap();

            let body = r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","handle":"account.test","accessJwt":"new-access","refreshJwt":"new-refresh"}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });

        let err = execute_with_store_and_endpoint(&mut store, "account.test", &endpoint, || {
            Ok(InputEvent::Value("app-pass".into()))
        })
        .unwrap_err();
        server.join().unwrap();

        assert_eq!(
            err.session_kind(),
            Some(CliSessionFailureKind::SessionSuperseded)
        );
        match &err {
            CliFailure::Session(SessionFailure::LoginWriteFailed { session, cause }) => {
                assert_eq!(
                    session.binding().did().as_str(),
                    "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
                );
                assert!(matches!(
                    cause,
                    neco_atproto::oauth::OAuthStoreFailure::Superseded { .. }
                ));
            }
            other => panic!("expected LoginWriteFailed, got {other:?}"),
        }
        let stored = store.read_active().unwrap();
        match stored.value {
            Occupant::Session(s) => {
                assert_eq!(
                    s.binding().did().as_str(),
                    "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
                );
            }
            Occupant::Vacant => panic!("expected other session to remain"),
        }
    }
}
