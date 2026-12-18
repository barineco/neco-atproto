// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

mod support;

use neco_atproto::{
    adapter,
    credentials::StoredSession,
    lexicon::{self, WireValue},
    Client, ExecutionContext, ExecutionPhase, InputBody, OperationInput, OperationSelection,
    RouteRole, RouteSelection, SdkCause, SdkFailureKind,
};
use neco_atproto_core::{Did, Nsid};
use necoherence::exact_json::{parse_json_text, JsonValue};
use necoherence::semantic_codegen_runtime::{self as rt, EncodeFailure, Nullable, RuntimeFailure};
use necoherence::semantic_types::PathStep;
use necoherence::semantic_validation::{DefaultFailure, ValidationFailure};
use std::collections::BTreeMap;
use std::error::Error;

fn lexicon_context() -> lexicon::Context<'static> {
    neco_atproto::initialize_lexicon()
        .expect("initialize lexicon")
        .wire_context()
        .expect("wire context")
}

#[test]
fn extras_collision() {
    let cx = lexicon_context();

    let required_collision = lexicon::com_atproto_server_createSession__defs_main_input_schema {
        allowTakendown: None,
        authFactorToken: None,
        identifier: "alice.test".into(),
        password: "secret".into(),
        extras: vec![(
            "password".into(),
            Nullable::Value(JsonValue::Str("override".into())),
        )],
    };
    let err = required_collision
        .write_wire(&cx)
        .expect_err("colliding required field in extras must fail");
    assert!(matches!(
        err,
        RuntimeFailure::Encode {
            failure: EncodeFailure::KeyCollision { ref key, .. },
            ..
        } if key == "password"
    ));

    let optional_collision = lexicon::com_atproto_server_createSession__defs_main_input_schema {
        allowTakendown: Some(true),
        authFactorToken: None,
        identifier: "alice.test".into(),
        password: "secret".into(),
        extras: vec![(
            "allowTakendown".into(),
            Nullable::Value(JsonValue::Bool(false)),
        )],
    };
    let opt_err = optional_collision
        .write_wire(&cx)
        .expect_err("colliding optional field in extras must fail");
    assert!(matches!(
        opt_err,
        RuntimeFailure::Encode {
            failure: EncodeFailure::KeyCollision { ref key, .. },
            ..
        } if key == "allowTakendown"
    ));
}

#[test]
fn extras_roundtrip() {
    let cx = lexicon_context();
    let future_obj =
        parse_json_text(r#"{"flag":true,"nested":9007199254740993}"#).expect("valid json");
    let original = lexicon::com_atproto_server_createSession__defs_main_input_schema {
        allowTakendown: Some(false),
        authFactorToken: None,
        identifier: "alice.test".into(),
        password: "secret".into(),
        extras: vec![
            ("futureNull".into(), Nullable::Null),
            ("futureObj".into(), Nullable::Value(future_obj)),
        ],
    };
    let wire = original.write_wire(&cx).expect("write_wire");
    let json = rt::encode_json(&wire).expect("encode_json");
    let decoded = lexicon::decode_with_defaults::<
        lexicon::com_atproto_server_createSession__defs_main_input_schema,
    >(&cx, &json)
    .expect("decode_with_defaults")
    .into_value();
    assert_eq!(decoded, original);
}

fn value_failure_has_field(err: &RuntimeFailure, field: &str) -> bool {
    let value_failure = match err {
        RuntimeFailure::Validation(ValidationFailure::Value(v))
        | RuntimeFailure::Defaults(DefaultFailure::Evaluation(ValidationFailure::Value(v))) => v,
        _ => return false,
    };
    value_failure
        .value_path
        .iter()
        .any(|step| matches!(step, PathStep::Field(name) if name == field))
}

#[test]
fn json_entry() {
    let cx = lexicon_context();

    let Err(missing_err) = lexicon::decode_with_defaults::<
        lexicon::com_atproto_server_createSession__defs_main_input_schema,
    >(&cx, r#"{"identifier":"alice.test"}"#) else {
        panic!("missing required field must fail");
    };
    assert!(
        value_failure_has_field(&missing_err, "password"),
        "expected missing password field failure, got {missing_err:?}"
    );

    let Err(null_err) = lexicon::decode_with_defaults::<
        lexicon::com_atproto_server_createSession__defs_main_input_schema,
    >(&cx, r#"{"identifier":"alice.test","password":null}"#) else {
        panic!("required null field must fail");
    };
    assert!(
        value_failure_has_field(&null_err, "password"),
        "expected null password field failure, got {null_err:?}"
    );

    let Err(type_err) = lexicon::decode_with_defaults::<
        lexicon::app_bsky_actor_getProfile__defs_main_parameters,
    >(&cx, r#"{"actor":123}"#) else {
        panic!("wrong type must fail");
    };
    assert!(
        value_failure_has_field(&type_err, "actor"),
        "expected wrong-type actor field failure, got {type_err:?}"
    );

    let nullable_ok = lexicon::decode_with_defaults::<
        lexicon::com_atproto_repo_putRecord__defs_main_input_schema,
    >(
        &cx,
        r#"{"collection":"app.bsky.feed.post","record":{"text":"hello"},"repo":"did:plc:actor","rkey":"3k2test","swapRecord":null,"extraNullable":null}"#,
    )
    .expect("nullable field null and nullable extra null must be accepted")
    .into_value();
    assert_eq!(nullable_ok.swapRecord, Some(Nullable::Null));
    assert_eq!(
        nullable_ok.extras,
        vec![("extraNullable".into(), Nullable::Null)]
    );
}

#[test]
fn service_auth_response_without_token_is_wire_failure() {
    let cx = lexicon_context();
    let client = Client::new().expect("client");
    let session = StoredSession::bearer(
        Did::new("did:plc:issuer").expect("did"),
        neco_atproto::HttpUrl::parse("https://pds.example").expect("url"),
        "access-secret".into(),
        None,
    )
    .expect("stored session");
    let (mut executor, _calls) = support::MockExecutor::new(vec![support::mock_response(
        200,
        BTreeMap::from([("Content-Type".into(), "application/json".into())]),
        br#"{"future":1}"#.to_vec(),
    )]);
    let route = RouteSelection::new("https://pds.example", RouteRole::PdsAccount).expect("route");
    let mut ctx = ExecutionContext::bearer(route, &mut executor, &session).expect("context");
    let params = lexicon::com_atproto_server_getServiceAuth__defs_main_parameters {
        aud: "did:web:video.bsky.app".into(),
        exp: Some(rt::Integer::from(1900u64)),
        lxm: Some(
            Nsid::new("app.bsky.video.uploadVideo")
                .expect("nsid")
                .as_str()
                .into(),
        ),
        extras: Vec::new(),
    };
    let wire_params = params.write_wire(&cx).expect("write_wire");

    let Err(failure) = client.execute(
        OperationSelection::Lexicon("com.atproto.server.getServiceAuth"),
        OperationInput {
            parameters: wire_params,
            body: InputBody::Empty,
        },
        &mut ctx,
    ) else {
        panic!("missing token in response must fail");
    };

    assert_eq!(failure.phase, ExecutionPhase::Response);
    assert_eq!(failure.kind, SdkFailureKind::Wire);
    let SdkCause::Wire(wire) = failure.cause() else {
        panic!("expected SdkCause::Wire, got {:?}", failure.cause());
    };
    assert_eq!(wire.field, "/token");
    let adapter_runtime = wire
        .source()
        .and_then(|err| err.downcast_ref::<adapter::AdapterRuntimeFailure>())
        .expect("WireFailure source must be AdapterRuntimeFailure");
    assert!(matches!(
        adapter_runtime,
        adapter::AdapterRuntimeFailure::Runtime(RuntimeFailure::Validation(
            ValidationFailure::Value(ref v)
        )) if v.value_path.iter().any(|step| matches!(step, PathStep::Field(name) if name == "token"))
    ));
}
