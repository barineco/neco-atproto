use crate::{
    environment,
    failure::{CliFailure, SessionFailure},
    identity,
    session_store::FileSessionStore,
};
use neco_atproto::{
    credentials::SessionCredential,
    oauth::{
        slot::{
            plan_logout_post, plan_pre_consume, ConsumeOutcome, ConsumePurpose, ConsumeRejection,
            ExchangeDisposition, LogoutConfirmBranch, LogoutOutcomeKind, RefreshConsumer,
            RefreshTokenState, RereadOccupant, StoreWriteOutcome,
        },
        OAuthNetwork, OAuthSessionStore, OAuthStoreFailure,
    },
    refresh_exchange::{ExecutorTransport, RefreshExchange},
    Client, RouteRole, RouteSelection,
};
use neco_atproto_cli_interaction::{confirm_yn, Confirmation, InputFailure, ReplContext};
use neco_atproto_xrpc::OperationExecutor;
use std::io::{self, Write};

pub fn execute(force: bool) -> Result<String, CliFailure> {
    execute_with_confirm(force, confirm_yn)
}

pub fn execute_in_repl(force: bool, repl: &mut ReplContext) -> Result<String, CliFailure> {
    execute_with_confirm(force, |prompt| repl.confirm_yn(prompt))
}

fn execute_with_confirm(
    force: bool,
    confirm: impl FnMut(&str) -> Result<Confirmation, InputFailure>,
) -> Result<String, CliFailure> {
    let mut store = FileSessionStore::from_environment()?;
    let network = environment::configured()?.1;
    execute_with_store_and_confirm(&mut store, network, force, confirm)
}

fn execute_with_store_and_confirm(
    store: &mut FileSessionStore,
    network: OAuthNetwork,
    force: bool,
    confirm: impl FnMut(&str) -> Result<Confirmation, InputFailure>,
) -> Result<String, CliFailure> {
    execute_with_executor(store, network, force, confirm, identity::xrpc_executor)
}

fn execute_with_executor<E: OperationExecutor>(
    store: &mut FileSessionStore,
    network: OAuthNetwork,
    force: bool,
    mut confirm: impl FnMut(&str) -> Result<Confirmation, InputFailure>,
    make_executor: impl FnOnce(&str) -> E,
) -> Result<String, CliFailure> {
    let before = store
        .active_session("logout", network)
        .map_err(CliFailure::Session)?;
    let r_before = before.revision;
    let session = before.value;

    if matches!(session.credential(), SessionCredential::OAuthDpop(_)) {
        store
            .clear_active(r_before)
            .map_err(|failure| CliFailure::Session(SessionFailure::Store(failure)))?;
        return Ok("logged out\n".into());
    }

    let endpoint = session.binding().resource().as_str();
    let route = RouteSelection::new(endpoint, RouteRole::PdsAccount)
        .map_err(|failure| CliFailure::Session(SessionFailure::Route(failure)))?;
    let mut executor = make_executor(endpoint);
    let client = Client::new().map_err(CliFailure::Sdk)?;

    let purpose = ConsumePurpose::Logout { force };
    let wait = store.lock_wait();
    let outcome = match store.consume(r_before, purpose, wait) {
        Ok(outcome) => outcome,
        Err(store_err) => {
            let _decision = plan_pre_consume(
                purpose,
                RereadOccupant::Session {
                    same_revision: true,
                    refresh: RefreshTokenState::Available,
                },
                StoreWriteOutcome::from_result(&Err::<(), _>(store_err.clone())),
            );
            return Err(CliFailure::Session(SessionFailure::Store(store_err)));
        }
    };

    let grant = match outcome {
        ConsumeOutcome::Grant(grant) => {
            let _decision = plan_pre_consume(
                purpose,
                RereadOccupant::Session {
                    same_revision: true,
                    refresh: RefreshTokenState::Available,
                },
                StoreWriteOutcome::Succeeded,
            );
            grant
        }
        ConsumeOutcome::Cleared(_) => {
            let _decision = plan_pre_consume(
                purpose,
                RereadOccupant::Session {
                    same_revision: true,
                    refresh: RefreshTokenState::Unavailable,
                },
                StoreWriteOutcome::Succeeded,
            );
            return Ok("logged out locally\n".into());
        }
        ConsumeOutcome::Rejected(ConsumeRejection::MissingSession) => {
            let _decision = plan_pre_consume(
                purpose,
                RereadOccupant::Vacant,
                StoreWriteOutcome::NotNeeded,
            );
            return Err(CliFailure::Session(SessionFailure::NotLoggedIn {
                command: "logout",
                path: store.active_path(),
            }));
        }
        ConsumeOutcome::Rejected(ConsumeRejection::Superseded { expected, found }) => {
            let _decision = plan_pre_consume(
                purpose,
                RereadOccupant::Session {
                    same_revision: false,
                    refresh: RefreshTokenState::Available,
                },
                StoreWriteOutcome::NotNeeded,
            );
            return Err(CliFailure::Session(SessionFailure::Store(
                OAuthStoreFailure::superseded(expected, found),
            )));
        }
        ConsumeOutcome::Rejected(ConsumeRejection::MissingRefreshToken) => {
            let _decision = plan_pre_consume(
                purpose,
                RereadOccupant::Session {
                    same_revision: true,
                    refresh: RefreshTokenState::Unavailable,
                },
                StoreWriteOutcome::NotNeeded,
            );
            return Err(CliFailure::Session(SessionFailure::MissingRefreshToken {
                command: "logout",
                path: store.active_path(),
            }));
        }
        ConsumeOutcome::Rejected(ConsumeRejection::RefreshConsumed) => {
            let _decision = plan_pre_consume(
                purpose,
                RereadOccupant::Session {
                    same_revision: true,
                    refresh: RefreshTokenState::Consumed,
                },
                StoreWriteOutcome::NotNeeded,
            );
            return Err(CliFailure::Session(SessionFailure::RefreshConsumed {
                command: "logout",
                path: store.active_path(),
            }));
        }
        ConsumeOutcome::AlreadyRefreshed(reread) => {
            return Err(CliFailure::Session(SessionFailure::Store(
                OAuthStoreFailure::superseded(r_before, reread.revision),
            )));
        }
    };

    let r_consumed = grant.consumed_revision();
    let mut transport = ExecutorTransport(&mut executor);
    let exchange = client.delete_session_exchange(route, &mut transport, &session);
    let disposition = ExchangeDisposition::from_exchange(&exchange);

    match disposition {
        ExchangeDisposition::Accepted => {
            let clear_res = grant.complete_clear(store);
            let _decision = plan_logout_post(
                disposition,
                LogoutConfirmBranch::NonInteractive,
                StoreWriteOutcome::NotNeeded,
                StoreWriteOutcome::from_result(&clear_res),
            );
            clear_res.map_err(|failure| CliFailure::Session(SessionFailure::Store(failure)))?;
            Ok("logged out\n".into())
        }
        ExchangeDisposition::NotSent => {
            let failure_text = exchange_failure_text(&exchange);
            let restore_res = grant.restore(store);
            let r_restored = match restore_res {
                Ok(rev) => rev,
                Err(store_err) => {
                    let _decision = plan_logout_post(
                        disposition,
                        if force {
                            LogoutConfirmBranch::Force
                        } else {
                            LogoutConfirmBranch::Declined
                        },
                        StoreWriteOutcome::from_result(&Err::<(), _>(store_err.clone())),
                        StoreWriteOutcome::NotNeeded,
                    );
                    return Err(CliFailure::Session(SessionFailure::Store(store_err)));
                }
            };

            if force {
                let _ = writeln!(
                    io::stderr().lock(),
                    "warning: could not contact server to revoke session ({failure_text}); removing local session"
                );
                let clear_res = store.clear_active(r_restored);
                let _decision = plan_logout_post(
                    disposition,
                    LogoutConfirmBranch::Force,
                    StoreWriteOutcome::Succeeded,
                    StoreWriteOutcome::from_result(&clear_res),
                );
                clear_res.map_err(|failure| CliFailure::Session(SessionFailure::Store(failure)))?;
                return Ok("logged out locally\n".into());
            }

            let _ = writeln!(
                io::stderr().lock(),
                "could not contact server to revoke session: {failure_text}"
            );
            let confirmation = confirm("Remove local session anyway? [y/N]: ")
                .map_err(|failure| CliFailure::Session(SessionFailure::Input(failure)))?;
            match confirmation {
                Confirmation::Confirmed => {
                    let clear_res = store.clear_active(r_restored);
                    let _decision = plan_logout_post(
                        disposition,
                        LogoutConfirmBranch::Confirmed,
                        StoreWriteOutcome::Succeeded,
                        StoreWriteOutcome::from_result(&clear_res),
                    );
                    clear_res
                        .map_err(|failure| CliFailure::Session(SessionFailure::Store(failure)))?;
                    Ok("logged out locally\n".into())
                }
                Confirmation::Interrupted => {
                    let decision = plan_logout_post(
                        disposition,
                        LogoutConfirmBranch::Interrupted,
                        StoreWriteOutcome::Succeeded,
                        StoreWriteOutcome::NotNeeded,
                    );
                    Err(map_logout_abort(decision.outcome))
                }
                Confirmation::Cancelled | Confirmation::EndOfInput => {
                    let decision = plan_logout_post(
                        disposition,
                        LogoutConfirmBranch::Declined,
                        StoreWriteOutcome::Succeeded,
                        StoreWriteOutcome::NotNeeded,
                    );
                    Err(map_logout_abort(decision.outcome))
                }
            }
        }
        ExchangeDisposition::Rejected | ExchangeDisposition::Unknown(_) => {
            let failure_text = exchange_failure_text(&exchange);
            if force {
                let _ = writeln!(
                    io::stderr().lock(),
                    "warning: could not contact server to revoke session ({failure_text}); removing local session"
                );
                let clear_res = grant.complete_clear(store);
                let _decision = plan_logout_post(
                    disposition,
                    LogoutConfirmBranch::Force,
                    StoreWriteOutcome::NotNeeded,
                    StoreWriteOutcome::from_result(&clear_res),
                );
                clear_res.map_err(|failure| CliFailure::Session(SessionFailure::Store(failure)))?;
                return Ok("logged out locally\n".into());
            }

            drop(grant);
            let _ = writeln!(
                io::stderr().lock(),
                "could not contact server to revoke session: {failure_text}"
            );
            let confirmation = confirm("Remove local session anyway? [y/N]: ")
                .map_err(|failure| CliFailure::Session(SessionFailure::Input(failure)))?;
            match confirmation {
                Confirmation::Confirmed => {
                    let clear_res = store.clear_active(r_consumed);
                    let _decision = plan_logout_post(
                        disposition,
                        LogoutConfirmBranch::Confirmed,
                        StoreWriteOutcome::NotNeeded,
                        StoreWriteOutcome::from_result(&clear_res),
                    );
                    clear_res
                        .map_err(|failure| CliFailure::Session(SessionFailure::Store(failure)))?;
                    Ok("logged out locally\n".into())
                }
                Confirmation::Interrupted => {
                    let decision = plan_logout_post(
                        disposition,
                        LogoutConfirmBranch::Interrupted,
                        StoreWriteOutcome::NotNeeded,
                        StoreWriteOutcome::NotNeeded,
                    );
                    Err(map_logout_abort(decision.outcome))
                }
                Confirmation::Cancelled | Confirmation::EndOfInput => {
                    let decision = plan_logout_post(
                        disposition,
                        LogoutConfirmBranch::Declined,
                        StoreWriteOutcome::NotNeeded,
                        StoreWriteOutcome::NotNeeded,
                    );
                    Err(map_logout_abort(decision.outcome))
                }
            }
        }
    }
}

fn exchange_failure_text(exchange: &RefreshExchange<()>) -> String {
    match exchange {
        RefreshExchange::Accepted(()) => String::new(),
        RefreshExchange::NotSent(failure) => failure.to_string(),
        RefreshExchange::Rejected(rejection) => rejection.to_string(),
        RefreshExchange::Unknown(failure) => failure.to_string(),
    }
}

fn map_logout_abort(outcome: LogoutOutcomeKind) -> CliFailure {
    match outcome {
        LogoutOutcomeKind::Interrupted => {
            CliFailure::Cancelled("logout cancelled by Ctrl-C".into())
        }
        _ => CliFailure::Cancelled(
            "logout cancelled; pass --force to remove the local session without server confirmation"
                .into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failure::CliSessionFailureKind;
    use neco_atproto::{
        credentials::{RefreshState, StoredSession},
        oauth::{
            slot::{Occupant, SessionRevision},
            OAuthNetwork, OAuthStoredBytes,
        },
    };
    use neco_atproto_core::Did;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
        thread,
        time::Duration,
    };

    fn bearer_session(endpoint: &str, refresh: Option<&str>) -> StoredSession {
        StoredSession::bearer(
            Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            neco_atproto::HttpUrl::parse(endpoint).unwrap(),
            "access-token".into(),
            refresh.map(str::to_owned),
        )
        .unwrap()
    }

    fn not_sent_executor(endpoint: &str) -> NotSentExecutor {
        NotSentExecutor {
            endpoint: endpoint.to_owned(),
        }
    }

    struct NotSentExecutor {
        endpoint: String,
    }

    impl OperationExecutor for NotSentExecutor {
        fn endpoint(&self) -> &str {
            &self.endpoint
        }

        fn execute(
            &mut self,
            operation_id: &str,
            instruction: necoherence::network_effect::HttpWireInstruction,
        ) -> Result<neco_atproto_xrpc::OperationExecution, neco_atproto_xrpc::ExecutionFailure>
        {
            use neco_atproto_xrpc::{
                instruction_digest, CausalIdentity, ExecutionFailure, OperationExecution,
            };
            use necoherence::network_effect::{
                observe_start, prepare, send_command, AttemptIdentity, AttemptInput, CommandStep,
                EffectStatus, HostConfiguration, HostFailure, HostStage, NetworkHostFailure,
                NetworkState, NetworkStep, PrepareStep, StartObservation, UnknownEffectReason,
            };
            use necoherence::request_progression::RequestIdentity;
            use std::sync::Arc;

            let attempt = AttemptIdentity {
                logical: RequestIdentity {
                    kind: operation_id.to_owned(),
                    provenance: "logout-not-sent@1".to_owned(),
                    revision: 0u8.into(),
                },
                ordinal: 0u8.into(),
            };
            let configuration = HostConfiguration {
                request_body_limit: 16_777_216u64.into(),
                response_body_limit: 16_777_216u64.into(),
                cancellation: None,
                monotonic_clock: None,
            };
            let input = AttemptInput {
                attempt: attempt.clone(),
                instruction: instruction.clone(),
                deadline: None,
                configuration: configuration.clone(),
            };
            let (state, prepared) = match prepare(NetworkState::default(), Arc::new(input)) {
                PrepareStep::Prepared(state, prepared) => (state, prepared),
                PrepareStep::Rejected(_, failure) => {
                    return Err(ExecutionFailure::Reducer(failure))
                }
            };
            let (state, _) = match send_command(state, prepared.clone()) {
                CommandStep::CommandReady(state, command) => (state, command),
                CommandStep::Rejected(_, failure) => {
                    return Err(ExecutionFailure::Reducer(failure))
                }
            };
            match observe_start(
                state,
                prepared,
                StartObservation::StartFailed {
                    failure: NetworkHostFailure {
                        attempt: attempt.clone(),
                        stage: HostStage::Start,
                        configuration,
                        cause: HostFailure::ExecutionStartFailed,
                    },
                    effect: EffectStatus::Unknown {
                        reason: UnknownEffectReason::HostFailure,
                    },
                },
            ) {
                NetworkStep::Terminal(state, settled) => Ok(OperationExecution {
                    ledger_record_count: necoherence::network_effect::network_attempts(&state)
                        .len(),
                    issued_command_count: 1,
                    causal_identity: CausalIdentity {
                        attempt,
                        instruction_digest: instruction_digest(&instruction)?,
                        handle: None,
                    },
                    state,
                    terminal: settled.terminal,
                }),
                NetworkStep::Rejected(_, failure) => Err(ExecutionFailure::Reducer(failure)),
                _ => Err(ExecutionFailure::UnexpectedStep),
            }
        }
    }

    fn spawn_single_status_server(
        status: u16,
        body: &'static str,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = Vec::new();
            while !buf.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                buf.push(byte[0]);
            }
            write!(
                stream,
                "HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        (endpoint, handle)
    }

    #[test]
    fn logout_confirmation_branches() {
        let endpoint = "http://127.0.0.1:19999";

        for (branch_name, force, conf, expect_ok, expected_delta) in [
            ("force", true, Confirmation::Cancelled, true, 3),
            ("confirmed", false, Confirmation::Confirmed, true, 3),
            ("interrupted", false, Confirmation::Interrupted, false, 2),
            ("cancelled", false, Confirmation::Cancelled, false, 2),
            ("eof", false, Confirmation::EndOfInput, false, 2),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut store = FileSessionStore::new(dir.path().to_owned());
            let r1 = store
                .replace_active(
                    SessionRevision::ABSENT,
                    Occupant::Session(bearer_session(endpoint, Some("ref-1"))),
                )
                .unwrap();
            let store_dir = dir.path().to_owned();
            let result = execute_with_executor(
                &mut store,
                OAuthNetwork::Development,
                force,
                |_| {
                    let mut probe = FileSessionStore::new(store_dir.clone());
                    assert!(
                        probe.lock_refresh(Duration::from_millis(50)).is_ok(),
                        "refresh lock must be released before confirm in {branch_name}"
                    );
                    Ok(conf)
                },
                not_sent_executor,
            );
            assert_eq!(result.is_ok(), expect_ok, "{branch_name}: {result:?}");
            let current = store.read_active().unwrap();
            assert_eq!(current.revision.epoch, r1.epoch);
            assert_eq!(
                current.revision.revision,
                r1.revision + expected_delta,
                "{branch_name}"
            );
            if expect_ok {
                assert!(matches!(current.value, Occupant::Vacant));
            } else {
                match current.value {
                    Occupant::Session(s) => {
                        assert!(matches!(s.refresh_state(), RefreshState::Available(_)));
                    }
                    Occupant::Vacant => panic!("expected restored session for {branch_name}"),
                }
            }
        }

        for (branch_name, force, conf, expect_ok, expected_delta) in [
            ("force", true, Confirmation::Cancelled, true, 2),
            ("confirmed", false, Confirmation::Confirmed, true, 2),
            ("interrupted", false, Confirmation::Interrupted, false, 1),
            ("cancelled", false, Confirmation::Cancelled, false, 1),
            ("eof", false, Confirmation::EndOfInput, false, 1),
        ] {
            let (ep, server) = spawn_single_status_server(400, r#"{"error":"InvalidRequest"}"#);
            let dir = tempfile::tempdir().unwrap();
            let mut store = FileSessionStore::new(dir.path().to_owned());
            let r1 = store
                .replace_active(
                    SessionRevision::ABSENT,
                    Occupant::Session(bearer_session(&ep, Some("ref-1"))),
                )
                .unwrap();
            let result = execute_with_store_and_confirm(
                &mut store,
                OAuthNetwork::Development,
                force,
                |_| Ok(conf),
            );
            server.join().unwrap();
            assert_eq!(result.is_ok(), expect_ok, "{branch_name}: {result:?}");
            let current = store.read_active().unwrap();
            assert_eq!(current.revision.epoch, r1.epoch);
            assert_eq!(
                current.revision.revision,
                expected_delta + 1,
                "{branch_name}"
            );
            if expect_ok {
                assert!(matches!(current.value, Occupant::Vacant));
            } else {
                match current.value {
                    Occupant::Session(s) => {
                        assert_eq!(s.refresh_state(), &RefreshState::Consumed);
                    }
                    Occupant::Vacant => panic!("expected Consumed session for {branch_name}"),
                }
            }
        }
    }

    #[test]
    fn logout_refused_keeps_consumed() {
        let (ep, server) = spawn_single_status_server(400, r#"{"error":"InvalidRequest"}"#);
        let dir = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(dir.path().to_owned());
        store
            .replace_active(
                SessionRevision::ABSENT,
                Occupant::Session(bearer_session(&ep, Some("ref-1"))),
            )
            .unwrap();
        let err =
            execute_with_store_and_confirm(&mut store, OAuthNetwork::Development, false, |_| {
                Ok(Confirmation::Cancelled)
            })
            .unwrap_err();
        server.join().unwrap();
        assert!(matches!(err, CliFailure::Cancelled(_)));

        let next_err =
            execute_with_store_and_confirm(&mut store, OAuthNetwork::Development, false, |_| {
                Ok(Confirmation::Cancelled)
            })
            .unwrap_err();
        assert_eq!(
            next_err.session_kind(),
            Some(CliSessionFailureKind::RefreshConsumed)
        );
    }

    #[test]
    fn logout_force_and_oauth_clear() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        listener.set_nonblocking(true).unwrap();

        for refresh in [None, Some("consumed")] {
            let dir = tempfile::tempdir().unwrap();
            let mut store = FileSessionStore::new(dir.path().to_owned());
            let base = bearer_session(&endpoint, refresh);
            let initial = if refresh.is_some() {
                base.with_consumed_refresh().unwrap()
            } else {
                base
            };
            let r1 = store
                .replace_active(SessionRevision::ABSENT, Occupant::Session(initial))
                .unwrap();

            let err_non_force = execute_with_store_and_confirm(
                &mut store,
                OAuthNetwork::Development,
                false,
                |_| Ok(Confirmation::Confirmed),
            )
            .unwrap_err();
            let expected_kind = if refresh.is_some() {
                CliSessionFailureKind::RefreshConsumed
            } else {
                CliSessionFailureKind::MissingRefreshToken
            };
            assert_eq!(err_non_force.session_kind(), Some(expected_kind));

            let ok =
                execute_with_store_and_confirm(&mut store, OAuthNetwork::Development, true, |_| {
                    Ok(Confirmation::Cancelled)
                })
                .unwrap();
            assert_eq!(ok, "logged out locally\n");
            let current = store.read_active().unwrap();
            assert_eq!(current.revision.epoch, r1.epoch);
            assert_eq!(current.revision.revision, 2);
            assert!(matches!(current.value, Occupant::Vacant));
        }

        let dir = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(dir.path().to_owned());
        let oauth_wire = serde_json::json!({
            "schema": 2,
            "epoch": "00000000000000000000000000000001",
            "revision": 1,
            "session": {
                "did": "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa",
                "resource": endpoint,
                "credential": {
                    "kind": "OAuthDpop",
                    "network": "Development",
                    "issuer": endpoint,
                    "client_id": "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9999%2Fcallback&scope=atproto",
                    "redirect_uri": "http://127.0.0.1:9999/callback",
                    "scope": ["atproto"],
                    "key": "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgWAxfsUN2m47cihNGx1ju88NGvVB-dJBE1ttLXmIU-OehRANCAAQBaFJJtD4LvVXRThps-JM9zeLSxSKiZOIE2R3pJiKDQF5xtOrMjjeAvRGIzBliiXb3tkuSarNGB2w1_4EmrmSk",
                    "access": "oauth-acc",
                    "refresh": { "state": "Available", "token": "oauth-ref" }
                }
            }
        });
        let oauth_bytes =
            OAuthStoredBytes::from_bytes(serde_json::to_vec(&oauth_wire).unwrap()).unwrap();
        let oauth_session = StoredSession::decode(OAuthNetwork::Development, &oauth_bytes).unwrap();
        let r1 = store
            .replace_active(SessionRevision::ABSENT, Occupant::Session(oauth_session))
            .unwrap();
        let ok =
            execute_with_store_and_confirm(&mut store, OAuthNetwork::Development, false, |_| {
                Ok(Confirmation::Cancelled)
            })
            .unwrap();
        assert_eq!(ok, "logged out\n");
        let current = store.read_active().unwrap();
        assert_eq!(current.revision.epoch, r1.epoch);
        assert_eq!(current.revision.revision, 2);
        assert!(matches!(current.value, Occupant::Vacant));
        assert!(listener.accept().is_err());
        assert_eq!(hits_clone.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn logout_keeps_epoch() {
        let (ep, server) = spawn_single_status_server(200, "");
        let dir = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(dir.path().to_owned());
        let r1 = store
            .replace_active(
                SessionRevision::ABSENT,
                Occupant::Session(bearer_session(&ep, Some("ref-1"))),
            )
            .unwrap();
        let out =
            execute_with_store_and_confirm(&mut store, OAuthNetwork::Development, false, |_| {
                Ok(Confirmation::Cancelled)
            })
            .unwrap();
        server.join().unwrap();
        assert_eq!(out, "logged out\n");
        let current = store.read_active().unwrap();
        assert_eq!(current.revision.epoch, r1.epoch);
        assert_eq!(current.revision.revision, 3);
        assert!(matches!(current.value, Occupant::Vacant));
    }
}
