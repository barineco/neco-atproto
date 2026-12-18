mod support;
use lexicon::WireValue;
use neco_atproto::{lexicon, Client};

#[test]
fn native_bindings_profile_provider_uses_single_native_library() {
    let admitted = neco_atproto::goals::admit_recipe(RecipeId::ProfileCurrentWithSession)
        .expect("recipe admission must succeed");
    assert!(admitted.composition().is_some());
    let generation = neco_atproto::adapter::initialize()
        .unwrap()
        .into_generation();
    let context = lexicon::initialize(&generation).unwrap();
    let client = Client::new().unwrap();
    let engine = GoalEngine::new(&client).unwrap();
    let (mut executor, requests) = support::MockExecutor::new(vec![support::mock_response(
        200,
        std::collections::BTreeMap::from([("content-type".into(), "application/json".into())]),
        br#"{"did":"did:plc:actor","handle":"actor.test","future":{"n":9007199254740993}}"#
            .to_vec(),
    )]);
    let mut session = Some(bearer());
    let mut service = None;
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    effects.bind(
        RecipeId::ProfileCurrentWithSession,
        "profile",
        GoalSite::anonymous(
            RouteSelection::new("https://pds.example", RouteRole::PublicAppView).unwrap(),
            &mut executor,
        )
        .unwrap(),
    );
    let GoalOutcome::Completed(completed) = engine.execute(
        GoalRequest {
            goal: GoalId::ProfileCurrent,
            recipe: RecipeSelection::Explicit(RecipeId::ProfileCurrentWithSession),
            inputs: GoalInputs::new(),
        },
        &mut effects,
    ) else {
        panic!("profile.current.with-session must complete");
    };
    let GoalValue::ProfileCurrent(profile) = completed.value else {
        panic!("expected ProfileCurrent value");
    };
    let wire = profile.write_wire(&context).unwrap();
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(
            &necoherence::semantic_codegen_runtime::encode_json(&wire).unwrap()
        )
        .unwrap(),
        serde_json::from_str::<serde_json::Value>(
            r#"{"did":"did:plc:actor","handle":"actor.test","future":{"n":9007199254740993}}"#
        )
        .unwrap()
    );
    let captured = requests.lock();
    assert_eq!(captured.len(), 1);
    assert!(captured[0].path.contains("actor=did%3Aplc%3Aactor"));
}

use neco_atproto::goals::*;
use neco_atproto::{RouteRole, RouteSelection, SessionTokenPurpose};
use necoherence::exact_json::JsonValue;
use std::collections::BTreeMap;

fn json(text: &str) -> JsonValue {
    necoherence::exact_json::parse_json_text(text).unwrap()
}
fn response(text: &str) -> Result<support::MockResponse, String> {
    support::mock_response(
        200,
        BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        text.as_bytes().to_vec(),
    )
}
fn bearer() -> neco_atproto::credentials::StoredSession {
    neco_atproto::credentials::StoredSession::bearer(
        neco_atproto_core::Did::new("did:plc:actor").unwrap(),
        neco_atproto::HttpUrl::parse("https://pds.example").unwrap(),
        "access-secret".into(),
        Some("refresh-secret".into()),
    )
    .unwrap()
}
fn login_input() -> GoalInput {
    GoalInput::ComAtprotoServerCreateSessionDefsMainInputSchema(
        lexicon::com_atproto_server_createSession__defs_main_input_schema {
            identifier: "actor.test".into(),
            password: "password-secret".into(),
            allowTakendown: None,
            authFactorToken: None,
            extras: Vec::new(),
        },
    )
}
fn request(recipe: RecipeId, inputs: GoalInputs) -> GoalRequest {
    GoalRequest {
        goal: recipe.goal(),
        recipe: RecipeSelection::Explicit(recipe),
        inputs,
    }
}
fn completed(outcome: GoalOutcome) -> GoalResponse {
    match outcome {
        GoalOutcome::Completed(value) => value,
        GoalOutcome::Failed(failure) => panic!("{failure}"),
        GoalOutcome::NeedsInput(value) => panic!("{value:?}"),
    }
}
fn failed(outcome: GoalOutcome) -> GoalFailure {
    match outcome {
        GoalOutcome::Failed(value) => value,
        _ => panic!("typed failure required"),
    }
}

#[test]
fn selection_presence_missing_ports_are_grouped_before_effects() {
    let client = Client::new().unwrap();
    let engine = GoalEngine::new(&client).unwrap();
    let mut session = None;
    let mut service = None;
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    let outcome = engine.execute(
        GoalRequest {
            goal: GoalId::ProfileCurrent,
            recipe: RecipeSelection::RequireUnique,
            inputs: GoalInputs::new(),
        },
        &mut effects,
    );
    let GoalOutcome::NeedsInput(needs) = outcome else {
        panic!("requirements required")
    };
    assert_eq!(needs.candidates.len(), 2);
    assert!(needs
        .candidates
        .iter()
        .all(|candidate| !candidate.missing.is_empty()));
    assert!(effects.session.is_none());
}

#[test]
fn selection_invalid_other_candidate_is_absolute_and_secret_safe() {
    let client = Client::new().unwrap();
    let engine = GoalEngine::new(&client).unwrap();
    let recipe = RecipeId::SessionCurrentAcquire;
    let mut inputs = GoalInputs::new();
    inputs.insert(
        recipe,
        "acquire.input",
        GoalInput::ComAtprotoServerCreateSessionDefsMainInputSchema(
            lexicon::com_atproto_server_createSession__defs_main_input_schema {
                identifier: "actor.test".into(),
                password: "never-display-secret".into(),
                allowTakendown: None,
                authFactorToken: None,
                extras: vec![
                    (
                        "extraSecret".into(),
                        necoherence::semantic_codegen_runtime::Nullable::Value(JsonValue::Str(
                            "never-display-secret".into(),
                        )),
                    ),
                    (
                        "futureBadNumber".into(),
                        necoherence::semantic_codegen_runtime::Nullable::Value(JsonValue::Dec(
                            "not-a-number".into(),
                        )),
                    ),
                ],
            },
        ),
    );
    let mut session = Some(bearer());
    let mut service = None;
    let (mut executor, calls) = support::MockExecutor::new(vec![]);
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    effects.bind(
        RecipeId::SessionCurrentRefresh,
        "refresh",
        GoalSite::bearer(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
            &mut executor,
            SessionTokenPurpose::Refresh,
        )
        .unwrap(),
    );
    let failure = failed(engine.execute(
        GoalRequest {
            goal: GoalId::SessionCurrent,
            recipe: RecipeSelection::RequireUnique,
            inputs,
        },
        &mut effects,
    ));
    assert!(matches!(failure.cause(), GoalFailureCause::Input { .. }));
    assert!(calls.lock().is_empty());
    assert!(!format!("{failure:?} {failure}").contains("never-display-secret"));
    assert!(failure.receipts().is_empty());
}

#[test]
fn selection_all_ready_recipes_are_ambiguous_and_explicit_mismatch_fails() {
    let client = Client::new().unwrap();
    let engine = GoalEngine::new(&client).unwrap();
    let mut inputs = GoalInputs::new();
    inputs.insert(
        RecipeId::SessionCurrentAcquire,
        "acquire.input",
        login_input(),
    );
    let mut session = Some(bearer());
    let mut service = None;
    let (mut acquire, calls_a) = support::MockExecutor::new(vec![]);
    let (mut refresh, calls_r) = support::MockExecutor::new(vec![]);
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    effects.bind(
        RecipeId::SessionCurrentAcquire,
        "acquire",
        GoalSite::anonymous(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
            &mut acquire,
        )
        .unwrap(),
    );
    effects.bind(
        RecipeId::SessionCurrentRefresh,
        "refresh",
        GoalSite::bearer(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
            &mut refresh,
            SessionTokenPurpose::Refresh,
        )
        .unwrap(),
    );
    let failure = failed(engine.execute(
        GoalRequest {
            goal: GoalId::SessionCurrent,
            recipe: RecipeSelection::RequireUnique,
            inputs,
        },
        &mut effects,
    ));
    let GoalFailureCause::Selection(GoalSelectionFailure::AmbiguousRecipe { ready }) =
        failure.cause()
    else {
        panic!("ambiguity required")
    };
    assert_eq!(ready.len(), 2);
    let failure = failed(engine.execute(
        GoalRequest {
            goal: GoalId::ProfileCurrent,
            recipe: RecipeSelection::Explicit(RecipeId::SessionCurrentAcquire),
            inputs: GoalInputs::new(),
        },
        &mut effects,
    ));
    assert!(matches!(
        failure.cause(),
        GoalFailureCause::Selection(GoalSelectionFailure::RecipeGoalMismatch)
    ));
    assert!(calls_a.lock().is_empty() && calls_r.lock().is_empty());
}

#[test]
fn profile_selected_session_did_and_exact_values_are_preserved() {
    let client = Client::new().unwrap();
    let engine = GoalEngine::new(&client).unwrap();
    let recipe = RecipeId::ProfileCurrentWithSession;
    let (mut executor, calls) = support::MockExecutor::new(vec![response(
        r#"{"did":"did:plc:actor","handle":"actor.test","future":{"n":9007199254740993}}"#,
    )]);
    let mut session = Some(bearer());
    let mut service = None;
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    effects.bind(
        recipe,
        "profile",
        GoalSite::bearer(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccountGateway).unwrap(),
            &mut executor,
            SessionTokenPurpose::Access,
        )
        .unwrap(),
    );
    let result = completed(engine.execute(request(recipe, GoalInputs::new()), &mut effects));
    let GoalValue::ProfileCurrent(value) = result.value else {
        panic!("native profile required")
    };
    assert_eq!(
        value.0.extras,
        vec![(
            "future".into(),
            necoherence::semantic_codegen_runtime::Nullable::Value(json(
                r#"{"n":9007199254740993}"#
            ))
        )]
    );
    assert_eq!(result.receipts.len(), 1);
    assert_eq!(calls.lock().len(), 1);
    assert!(calls.lock()[0].path.contains("actor=did%3Aplc%3Aactor"));
    assert!(calls.lock()[0]
        .headers
        .values()
        .any(|value| value == "Bearer access-secret"));
}

#[test]
fn profile_login_has_two_sites_and_installs_the_actual_session() {
    let client = Client::new().unwrap();
    let engine = GoalEngine::new(&client).unwrap();
    let recipe = RecipeId::ProfileCurrentWithLogin;
    let (mut login, calls_l) = support::MockExecutor::new(vec![response(
        r#"{"did":"did:plc:actor","handle":"actor.test","accessJwt":"new-access","refreshJwt":"new-refresh"}"#,
    )]);
    let (mut profile, calls_p) = support::MockExecutor::new(vec![response(
        r#"{"did":"did:plc:actor","handle":"actor.test"}"#,
    )]);
    let mut session = None;
    let mut service = None;
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    effects.bind(
        recipe,
        "login",
        GoalSite::anonymous(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
            &mut login,
        )
        .unwrap(),
    );
    effects.bind(
        recipe,
        "profile",
        GoalSite::bearer(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccountGateway).unwrap(),
            &mut profile,
            SessionTokenPurpose::Access,
        )
        .unwrap(),
    );
    let mut inputs = GoalInputs::new();
    inputs.insert(recipe, "login.input", login_input());
    let result = completed(engine.execute(request(recipe, inputs), &mut effects));
    assert_eq!(
        result
            .receipts
            .iter()
            .map(|receipt| receipt.site)
            .collect::<Vec<_>>(),
        vec!["login", "profile"]
    );
    assert_eq!(calls_l.lock().len(), 1);
    assert_eq!(calls_p.lock().len(), 1);
    assert!(calls_p.lock()[0]
        .headers
        .values()
        .any(|value| value == "Bearer new-access"));
    assert_eq!(
        effects.session.as_ref().unwrap().binding().did().as_str(),
        "did:plc:actor"
    );
}

#[test]
fn sessions_refresh_failure_keeps_the_old_session_and_owned_sdk_cause() {
    let client = Client::new().unwrap();
    let engine = GoalEngine::new(&client).unwrap();
    let recipe = RecipeId::SessionCurrentRefresh;
    let (mut executor, calls) = support::MockExecutor::new(vec![support::mock_response(
        401,
        BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        br#"{"error":"ExpiredToken","message":"secret-error-body"}"#.to_vec(),
    )]);
    let mut session = Some(bearer());
    let before = session.as_ref().unwrap().encode().unwrap();
    let mut service = None;
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    effects.bind(
        recipe,
        "refresh",
        GoalSite::bearer(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
            &mut executor,
            SessionTokenPurpose::Refresh,
        )
        .unwrap(),
    );
    let failure = failed(engine.execute(request(recipe, GoalInputs::new()), &mut effects));
    assert!(matches!(failure.cause(), GoalFailureCause::Execution(_)));
    let _ = before;
    let after = effects.session.as_ref().unwrap();
    assert_eq!(after.binding(), &bearer().binding().clone());
    assert!(matches!(
        after.refresh_state(),
        neco_atproto::credentials::RefreshState::Consumed
    ));
    assert_eq!(calls.lock().len(), 1);
    assert!(failure.effects().is_empty() && failure.receipts().is_empty());
    assert!(!format!("{failure:?}").contains("secret-error-body"));
    let GoalFailureCause::Execution(execution_failure) = failure.cause() else {
        panic!("execution failure required")
    };
    assert_eq!(execution_failure.recipe, RecipeId::SessionCurrentRefresh);
    let Some(GoalProviderFailure::Sdk(cause)) = execution_failure.provider() else {
        panic!("owned SDK cause required")
    };
    assert!(cause.observation().is_some());
}

#[test]
fn sessions_acquire_refresh_and_delete_reduce_only_successes() {
    let client = Client::new().unwrap();
    let engine = GoalEngine::new(&client).unwrap();
    let mut session = None;
    let mut service = None;
    let recipe = RecipeId::SessionCurrentAcquire;
    let (mut executor, _) = support::MockExecutor::new(vec![response(
        r#"{"did":"did:plc:actor","handle":"actor.test","accessJwt":"acquired-access","refreshJwt":"acquired-refresh"}"#,
    )]);
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    effects.bind(
        recipe,
        "acquire",
        GoalSite::anonymous(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
            &mut executor,
        )
        .unwrap(),
    );
    let mut inputs = GoalInputs::new();
    inputs.insert(recipe, "acquire.input", login_input());
    assert!(matches!(
        completed(engine.execute(request(recipe, inputs), &mut effects)).value,
        GoalValue::SessionCurrent(SessionValue::Acquired(_))
    ));
    drop(effects);
    let recipe = RecipeId::SessionCurrentRefresh;
    let (mut executor, _) = support::MockExecutor::new(vec![response(
        r#"{"did":"did:plc:actor","handle":"actor.test","accessJwt":"refreshed-access","refreshJwt":"refreshed-refresh"}"#,
    )]);
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    effects.bind(
        recipe,
        "refresh",
        GoalSite::bearer(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
            &mut executor,
            SessionTokenPurpose::Refresh,
        )
        .unwrap(),
    );
    assert!(matches!(
        completed(engine.execute(request(recipe, GoalInputs::new()), &mut effects)).value,
        GoalValue::SessionCurrent(SessionValue::Refreshed(_))
    ));
    drop(effects);
    let recipe = RecipeId::ComAtprotoServerDeleteSessionDefault;
    let (mut executor, calls) = support::MockExecutor::new(vec![response("")]);
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    effects.bind(
        recipe,
        "operation",
        GoalSite::bearer(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
            &mut executor,
            SessionTokenPurpose::Refresh,
        )
        .unwrap(),
    );
    let result = completed(engine.execute(request(recipe, GoalInputs::new()), &mut effects));
    assert!(effects.session.is_none());
    assert!(matches!(
        result.effects.as_slice(),
        [GoalEffect::SessionCleared { .. }]
    ));
    assert!(calls.lock()[0]
        .headers
        .values()
        .any(|value| value == "Bearer refreshed-refresh"));
}

#[test]
fn required_absence_null_type_and_unknown_union_fail_before_dispatch() {
    let client = Client::new().unwrap();
    let engine = GoalEngine::new(&client).unwrap();
    let recipe = RecipeId::AppBskyActorGetProfileDefault;
    let apply_writes = RecipeId::ComAtprotoRepoApplyWritesDefault;
    let mut session = None;
    let mut service = None;
    let (mut executor, calls) = support::MockExecutor::new(vec![]);
    let (mut apply_executor, apply_calls) = support::MockExecutor::new(vec![]);
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    effects.bind(
        recipe,
        "operation",
        GoalSite::anonymous(
            RouteSelection::new("https://pds.example", RouteRole::PublicAppView).unwrap(),
            &mut executor,
        )
        .unwrap(),
    );
    effects.bind(
        apply_writes,
        "operation",
        GoalSite::anonymous(
            RouteSelection::new("https://pds.example", RouteRole::PdsRepository).unwrap(),
            &mut apply_executor,
        )
        .unwrap(),
    );
    for raw_json in ["{}", r#"{"actor":null}"#, r#"{"actor":123}"#] {
        let Err(failure) = engine.input_json(recipe, "operation.params", raw_json) else {
            panic!("invalid actor input {raw_json} must fail");
        };
        assert!(matches!(failure.cause(), GoalFailureCause::Input { .. }));
    }
    let Err(union_failure) = engine.input_json(
        apply_writes,
        "operation.input",
        r#"{"repo":"did:plc:actor","writes":[{"$type":"unknown.union#variant"}]}"#,
    ) else {
        panic!("unknown union variant must fail");
    };
    assert!(matches!(
        union_failure.cause(),
        GoalFailureCause::Input { .. }
    ));
    for actor in ["", "not a handle", "did:invalid"] {
        let mut inputs = GoalInputs::new();
        inputs.insert(
            recipe,
            "operation.params",
            GoalInput::AppBskyActorGetProfileDefsMainParameters(
                lexicon::app_bsky_actor_getProfile__defs_main_parameters {
                    actor: actor.into(),
                    extras: Vec::new(),
                },
            ),
        );
        assert!(matches!(
            failed(engine.execute(request(recipe, inputs), &mut effects)).cause(),
            GoalFailureCause::Input { .. }
        ));
    }
    assert!(calls.lock().is_empty());
    assert!(apply_calls.lock().is_empty());
}

#[test]
fn exact_values_binary_source_receipt_preserves_non_utf8_and_mime() {
    let client = Client::new().unwrap();
    let engine = GoalEngine::new(&client).unwrap();
    let recipe = RecipeId::ComAtprotoSyncGetBlobDefault;
    let (mut executor, calls) = support::MockExecutor::new(vec![support::mock_response(
        200,
        BTreeMap::from([("Content-Type".into(), "image/png; version=1".into())]),
        vec![0, 128, 255],
    )]);
    let mut session = None;
    let mut service = None;
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    effects.bind(
        recipe,
        "operation",
        GoalSite::anonymous(
            RouteSelection::new("https://pds.example", RouteRole::PdsPublic).unwrap(),
            &mut executor,
        )
        .unwrap(),
    );
    let mut inputs = GoalInputs::new();
    inputs.insert(
        recipe,
        "operation.params",
        GoalInput::ComAtprotoSyncGetBlobDefsMainParameters(
            lexicon::com_atproto_sync_getBlob__defs_main_parameters {
                did: "did:plc:actor".into(),
                cid: "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku".into(),
                extras: Vec::new(),
            },
        ),
    );
    let result = completed(engine.execute(request(recipe, inputs), &mut effects));
    let GoalValue::ComAtprotoSyncGetBlob(output) = result.value else {
        panic!("binary required")
    };
    assert_eq!(output.bytes, vec![0, 128, 255]);
    assert_eq!(output.media_type, "image/png; version=1");
    assert_eq!(
        result.receipts[0].media_type.as_deref(),
        Some("image/png; version=1")
    );
    assert_eq!(result.receipts[0].site, "operation");
    assert_eq!(calls.lock().len(), 1);
}

#[test]
fn failures_reducer_keeps_success_receipt_and_redacts_raw_native_failure() {
    let client = Client::new().unwrap();
    let engine = GoalEngine::new(&client).unwrap();
    let recipe = RecipeId::SessionCurrentAcquire;
    let (mut executor, calls) = support::MockExecutor::new(vec![response(
        r#"{"did":"did:plc:actor","handle":"actor.test","accessJwt":"","refreshJwt":"secret-refresh"}"#,
    )]);
    let mut session = None;
    let mut service = None;
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, 100);
    effects.bind(
        recipe,
        "acquire",
        GoalSite::anonymous(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
            &mut executor,
        )
        .unwrap(),
    );
    let mut inputs = GoalInputs::new();
    inputs.insert(recipe, "acquire.input", login_input());
    let failure = failed(engine.execute(request(recipe, inputs), &mut effects));
    assert_eq!(failure.receipts().len(), 1);
    assert_eq!(
        failure.receipts()[0].selection,
        neco_atproto::OperationSelection::Lexicon("com.atproto.server.createSession")
    );
    assert!(failure.effects().is_empty());
    assert!(effects.session.is_none());
    assert_eq!(calls.lock().len(), 1);
    assert!(!format!("{failure:?} {failure}").contains("secret-refresh"));
}

fn video_run(
    provider: bool,
    expires_at: Option<u64>,
    now: u64,
) -> (GoalOutcome, usize, usize, usize, usize, bool, bool) {
    let client = Client::new().unwrap();
    let engine = GoalEngine::new(&client).unwrap();
    let recipe = RecipeId::VideoUploadStatus;
    let (mut login, calls_l) = support::MockExecutor::new(vec![response(
        r#"{"did":"did:plc:actor","handle":"actor.test","accessJwt":"login-access","refreshJwt":"login-refresh"}"#,
    )]);
    let (mut acquisition, calls_a) = support::MockExecutor::new(vec![response(
        r#"{"token":"service-secret","future":9007199254740993}"#,
    )]);
    let upload_body = if provider {
        r#"{"jobId":"job","did":"did:plc:actor","state":"JOB_STATE_PROCESSING","future":null}"#
    } else {
        r#"{"jobStatus":{"jobId":"job","did":"did:plc:actor","state":"JOB_STATE_PROCESSING","future":null}}"#
    };
    let (mut upload, calls_u) =
        support::MockExecutor::with_endpoint("https://video.bsky.app", vec![response(upload_body)]);
    let (mut status, calls_s) = support::MockExecutor::with_endpoint(
        "https://video.bsky.app",
        vec![response(
            r#"{"jobStatus":{"jobId":"job","did":"did:plc:actor","state":"JOB_STATE_COMPLETED","future":{"n":9007199254740993}}}"#,
        )],
    );
    let mut session = None;
    let mut service = None;
    let mut boundary = InMemorySiteBoundary::new();
    let mut effects = GoalExecution::new(&mut session, &mut service, &mut boundary, now);
    effects.video = Some(if provider {
        VideoContract::BlueskyVideoUpload {
            name: "movie.mp4".into(),
        }
    } else {
        VideoContract::Lexicon {
            purpose: neco_atproto::ServiceTokenPurpose::DelegatedService,
            recipient: neco_atproto_xrpc::XrpcOrigin::parse("https://video.bsky.app").unwrap(),
        }
    });
    effects.bind(
        recipe,
        "login",
        GoalSite::anonymous(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
            &mut login,
        )
        .unwrap(),
    );
    effects.bind(
        recipe,
        "service-auth",
        GoalSite::bearer(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
            &mut acquisition,
            SessionTokenPurpose::Access,
        )
        .unwrap(),
    );
    effects.bind(
        recipe,
        "upload",
        GoalSite::service(
            RouteSelection::new("https://video.bsky.app", RouteRole::Video).unwrap(),
            &mut upload,
        )
        .unwrap()
        .with_media_type("video/mp4"),
    );
    effects.bind(
        recipe,
        "status",
        GoalSite::anonymous(
            RouteSelection::new("https://video.bsky.app", RouteRole::Video).unwrap(),
            &mut status,
        )
        .unwrap(),
    );
    let mut inputs = GoalInputs::new();
    inputs.insert(recipe, "login.input", login_input());
    inputs.insert(
        recipe,
        "upload.input",
        GoalInput::AppBskyVideoUploadVideoDefsMainInput(
            lexicon::app_bsky_video_uploadVideo__defs_main_input(
                necoherence::semantic_codegen_runtime::Bytes {
                    data: vec![0, 128, 255],
                    wire: None,
                },
            ),
        ),
    );
    if !provider {
        inputs.insert(
            recipe,
            "service-auth.params",
            GoalInput::ComAtprotoServerGetServiceAuthDefsMainParameters(
                lexicon::com_atproto_server_getServiceAuth__defs_main_parameters {
                    aud: "did:example:explicit-audience".into(),
                    lxm: Some("app.bsky.video.uploadVideo".into()),
                    exp: expires_at.map(Into::into),
                    extras: vec![(
                        "future".into(),
                        necoherence::semantic_codegen_runtime::Nullable::Value(json(
                            "9007199254740993",
                        )),
                    )],
                },
            ),
        );
    }
    let outcome = engine.execute(request(recipe, inputs), &mut effects);
    if !calls_u.lock().is_empty() {
        assert_eq!(calls_u.lock()[0].body, vec![0, 128, 255]);
        assert!(calls_u.lock()[0]
            .headers
            .values()
            .any(|value| value == "Bearer service-secret"));
    }
    let counts = (
        calls_l.lock().len(),
        calls_a.lock().len(),
        calls_u.lock().len(),
        calls_s.lock().len(),
    );
    (
        outcome,
        counts.0,
        counts.1,
        counts.2,
        counts.3,
        effects.session.is_some(),
        effects.service.is_some(),
    )
}

#[test]
fn video_generic_and_provider_preserve_four_sites_and_explicit_contract_receipts() {
    for provider in [false, true] {
        let (outcome, login, acquisition, upload, status, session, service) =
            video_run(provider, Some(1900), 100);
        let result = completed(outcome);
        assert_eq!((login, acquisition, upload, status), (1, 1, 1, 1));
        assert!(session && service);
        assert_eq!(
            result
                .receipts
                .iter()
                .map(|receipt| receipt.site)
                .collect::<Vec<_>>(),
            vec!["login", "service-auth", "upload", "status"]
        );
        assert_eq!(
            result.receipts[2].selection,
            if provider {
                neco_atproto::OperationSelection::BlueskyVideoUpload
            } else {
                neco_atproto::OperationSelection::Lexicon("app.bsky.video.uploadVideo")
            }
        );
        let GoalValue::VideoStatus(status) = result.value else {
            panic!("native status required")
        };
        assert_eq!(
            status.extras,
            vec![(
                "future".into(),
                necoherence::semantic_codegen_runtime::Nullable::Value(json(
                    r#"{"n":9007199254740993}"#
                ))
            )]
        );
    }
}

#[test]
fn video_failures_at_service_use_preserve_both_prior_effects_and_receipts() {
    let (outcome, login, acquisition, upload, status, session, service) =
        video_run(false, Some(50), 100);
    let failure = failed(outcome);
    assert_eq!((login, acquisition, upload, status), (1, 1, 0, 0));
    assert!(session && service);
    assert_eq!(failure.receipts().len(), 2);
    assert_eq!(failure.effects().len(), 2);
    assert!(matches!(failure.cause(), GoalFailureCause::Execution(_)));
    assert!(!format!("{failure:?} {failure}").contains("service-secret"));
}

#[test]
fn video_service_parameters_are_checked_before_service_auth_request() {
    let (outcome, login, acquisition, upload, status, session, service) =
        video_run(false, None, 100);
    let failure = failed(outcome);
    assert_eq!((login, acquisition, upload, status), (1, 0, 0, 0));
    assert!(session && !service);
    assert!(failure.to_string().contains("policy Expiry"), "{failure}");
}
