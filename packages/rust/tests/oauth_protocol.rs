#![allow(clippy::result_large_err)]
use neco_atproto::{credentials::StoredSession, oauth::*};
use std::{collections::BTreeMap, time::Duration};
#[derive(Default)]
struct CustomStore(BTreeMap<OAuthStoreKey, OAuthStoredBytes>);
impl OAuthSessionStore for CustomStore {
    fn load(&mut self, k: &OAuthStoreKey) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
        Ok(self.0.get(k).cloned())
    }
    fn save(&mut self, k: &OAuthStoreKey, b: &OAuthStoredBytes) -> Result<(), OAuthStoreFailure> {
        self.0.insert(k.clone(), b.clone());
        Ok(())
    }
    fn remove(&mut self, k: &OAuthStoreKey) -> Result<(), OAuthStoreFailure> {
        self.0.remove(k);
        Ok(())
    }
}
#[allow(dead_code)]
fn public_journey_signature_linkage(
    http: &mut OAuthHttpClient,
    store: &mut CustomStore,
    subject: OAuthLoginSubject,
    callback: &str,
) -> Result<(), OAuthFailure> {
    let client = OAuthClient::loopback(
        url::Url::parse("http://127.0.0.1:5555/callback").unwrap(),
        vec!["atproto".into()],
    )?;
    let a = oauth_begin(
        http,
        store,
        subject,
        client,
        OAuthExecutionControl::default(),
    )?;
    let s = oauth_complete(
        http,
        store,
        &a.pending,
        callback,
        OAuthExecutionControl::default(),
    )?;
    let resource = s
        .binding()
        .resource()
        .join("xrpc/com.atproto.server.getSession")
        .unwrap();
    let _ = oauth_resource(
        http,
        store,
        OAuthResourceRequest::new(OAuthNetwork::Public, "GET", resource, vec![], vec![])?,
        OAuthExecutionControl::default(),
    )?;
    let _ = oauth_refresh(http, store, OAuthExecutionControl::default())?;
    let _ = oauth_abandon(store, &a.pending)?;
    Ok(())
}
#[test]
fn external_consumer_stores_canonical_credential_and_cancels_dispatch() {
    let s = StoredSession::bearer(
        neco_atproto_core::Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap(),
        url::Url::parse("https://pds.example").unwrap(),
        "secret-access".into(),
        None,
    )
    .unwrap();
    let b = s.encode().unwrap();
    let mut store = CustomStore::default();
    store.save(&s.store_key(), &b).unwrap();
    assert_eq!(
        StoredSession::decode(
            OAuthNetwork::Public,
            &store.load(&s.store_key()).unwrap().unwrap()
        )
        .unwrap()
        .credential()
        .auth_scheme(),
        "Bearer"
    );
    let configuration = necoherence::network_effect::HostConfiguration {
        request_body_limit: 1024u64.into(),
        response_body_limit: 1024u64.into(),
        cancellation: None,
        monotonic_clock: None,
    };
    let mut http =
        OAuthHttpClient::new(OAuthNetwork::Public, configuration, Duration::from_secs(1)).unwrap();
    let signal = OAuthCancellationSignal::default();
    signal.cancel();
    let failure = oauth_resource(
        &mut http,
        &mut store,
        OAuthResourceRequest::new(
            OAuthNetwork::Public,
            "GET",
            url::Url::parse("https://pds.example/xrpc/test?secret-query=1").unwrap(),
            vec![],
            vec![],
        )
        .unwrap(),
        OAuthExecutionControl {
            timeout: Duration::from_secs(1),
            cancellation: signal,
        },
    )
    .unwrap_err();
    assert_eq!(failure.kind, OAuthFailureKind::Cancelled);
    assert!(matches!(
        failure.dispatch,
        OAuthDispatchState::BeforeDispatch { .. }
    ));
    let public = format!(
        "{failure:?} {failure} {:?}",
        std::error::Error::source(&failure)
    );
    assert!(!public.contains("secret-access"));
    assert!(!public.contains("secret-query"));
}

#[test]
fn external_consumer_executes_begin_cancellation_and_refresh_missing_session() {
    use neco_atproto_identity::{
        fixture::FixtureIdentityTransport, IdentityResolver, ResolutionEnvironment,
        ResolutionObservation, ResolvingIdentity, SourceKind,
    };
    let did = neco_atproto_core::Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap();
    let document = serde_json::json!({
        "id": did.as_str(),
        "service": [{
            "id": format!("{}#atproto_pds", did.as_str()),
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": "https://pds.example"
        }]
    });
    let observations = BTreeMap::from([(
        did.as_str().into(),
        Ok(ResolutionObservation::new(
            "resolve",
            "fixture",
            serde_json::to_vec(&document).unwrap(),
            SourceKind::Fixture,
        )),
    )]);
    let mut identity = ResolvingIdentity::new(
        FixtureIdentityTransport::new(BTreeMap::new(), observations),
        ResolutionEnvironment::Public,
    );
    let subject = OAuthLoginSubject {
        identity: identity
            .resolve_identity(&neco_atproto_core::AtIdentifier::Did(did))
            .unwrap(),
        login_hint: "did:plc:abcdefghijklmnopqrstuvwx".into(),
    };
    let configuration = necoherence::network_effect::HostConfiguration {
        request_body_limit: 1024u64.into(),
        response_body_limit: 1024u64.into(),
        cancellation: None,
        monotonic_clock: None,
    };
    let mut http =
        OAuthHttpClient::new(OAuthNetwork::Public, configuration, Duration::from_secs(1)).unwrap();
    let mut store = CustomStore::default();
    let signal = OAuthCancellationSignal::default();
    signal.cancel();
    let client = OAuthClient::loopback(
        url::Url::parse("http://127.0.0.1:5555/callback").unwrap(),
        vec!["atproto".into()],
    )
    .unwrap();
    let failure = oauth_begin(
        &mut http,
        &mut store,
        subject,
        client,
        OAuthExecutionControl {
            timeout: Duration::from_secs(1),
            cancellation: signal,
        },
    )
    .unwrap_err();
    assert_eq!(failure.operation, OAuthOperation::Begin);
    assert_eq!(failure.kind, OAuthFailureKind::Cancelled);
    assert!(matches!(
        failure.dispatch,
        OAuthDispatchState::BeforeDispatch { .. }
    ));
    let failure =
        oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default()).unwrap_err();
    assert_eq!(failure.operation, OAuthOperation::Refresh);
    assert_eq!(failure.kind, OAuthFailureKind::MissingSession);
}

#[test]
fn oauth_linkage_common_client_accepts_external_public_store_for_get_and_post() {
    use neco_atproto::{
        Client, ExecutionContext, InputBody, OperationInput, OperationSelection, RouteRole,
        RouteSelection, SdkCause,
    };
    let client = Client::new().unwrap();
    let configuration = necoherence::network_effect::HostConfiguration {
        request_body_limit: 1024u64.into(),
        response_body_limit: 1024u64.into(),
        cancellation: None,
        monotonic_clock: None,
    };
    let mut http =
        OAuthHttpClient::new(OAuthNetwork::Public, configuration, Duration::from_secs(1)).unwrap();
    let mut store = CustomStore::default();
    for (selection, body) in [
        (
            OperationSelection::Lexicon("app.bsky.actor.getPreferences"),
            InputBody::Empty,
        ),
        (
            OperationSelection::Lexicon("app.bsky.actor.putPreferences"),
            InputBody::Json(
                necoherence::exact_json::parse_json_text("{\"preferences\":[]}").unwrap(),
            ),
        ),
    ] {
        let mut context = ExecutionContext::oauth(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccountGateway).unwrap(),
            &mut http,
            &mut store,
            OAuthExecutionControl::default(),
        )
        .unwrap();
        let Err(failure) = client.execute(
            selection,
            OperationInput {
                parameters: necoherence::exact_json::JsonValue::Obj(vec![]),
                body,
            },
            &mut context,
        ) else {
            panic!()
        };
        assert!(
            matches!(failure.cause(), SdkCause::OAuth(cause) if cause.kind == OAuthFailureKind::MissingSession)
        );
        assert_eq!(failure.operation_identity, selection.identity());
    }
}
