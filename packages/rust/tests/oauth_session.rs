mod support;

use neco_atproto::{
    credentials::StoredSession, Client, ExecutionContext, ExecutionEvidence, InputBody,
    OperationInput, OperationSelection, RouteRole, RouteSelection, SdkCause, SessionTokenPurpose,
};
use necoherence::network_effect::AttemptDisposition;
use std::collections::BTreeMap;
use support::{mock_response, MockExecutor};

#[test]
fn unauthorized_bearer_response_preserves_failure_without_automatic_resend() {
    let client = Client::new().unwrap();
    let credentials = StoredSession::bearer(
        neco_atproto_core::Did::new("did:plc:self").unwrap(),
        "https://pds.example".parse().unwrap(),
        "stale-access".into(),
        Some("refresh-token".into()),
    )
    .unwrap();
    let (mut executor, requests) = MockExecutor::new(vec![
        mock_response(
            401,
            BTreeMap::from([("Content-Type".into(), "application/json".into())]),
            br#"{"error":"Unauthorized"}"#,
        ),
        mock_response(200, BTreeMap::new(), b"{}"),
    ]);
    let mut context = ExecutionContext::bearer(
        RouteSelection::new("https://pds.example", RouteRole::PdsAccountGateway).unwrap(),
        &mut executor,
        &credentials,
        SessionTokenPurpose::Access,
    )
    .unwrap();
    let result = client.execute(
        OperationSelection::Lexicon("app.bsky.graph.muteActor"),
        OperationInput {
            parameters: necoherence::exact_json::parse_json_text("{}").unwrap(),
            body: InputBody::Json(
                necoherence::exact_json::parse_json_text(r#"{"actor":"did:plc:target"}"#).unwrap(),
            ),
        },
        &mut context,
    );
    let Err(failure) = result else {
        panic!("401 must remain a typed operation failure")
    };
    assert!(matches!(failure.cause(), SdkCause::Xrpc(_)));
    let Some(ExecutionEvidence::Network(execution)) = failure.observation() else {
        panic!("network evidence must remain available")
    };
    assert_eq!(requests.lock().len(), 1);
    assert_eq!(execution.issued_command_count, 1);
    let attempts = necoherence::network_effect::network_attempts(&execution.state);
    assert_eq!(attempts.len(), 1);
    assert!(matches!(
        attempts[0].disposition,
        AttemptDisposition::Settled { .. }
    ));
}
