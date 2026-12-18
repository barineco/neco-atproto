#![allow(clippy::result_large_err)]
use neco_atproto::{
    credentials::StoredSession,
    oauth::{
        slot::{Occupant, RefreshLockGuard, SessionRevision, Versioned},
        store::{NonceKey, PendingKey},
        DpopNonce, *,
    },
};
use std::{collections::BTreeMap, time::Duration};
struct CustomStore {
    pending: BTreeMap<PendingKey, OAuthStoredBytes>,
    active: Versioned<Occupant>,
    nonces: BTreeMap<NonceKey, DpopNonce>,
}
impl Default for CustomStore {
    fn default() -> Self {
        Self {
            pending: BTreeMap::new(),
            active: Versioned::new(SessionRevision::new(1, 1), Occupant::Vacant),
            nonces: BTreeMap::new(),
        }
    }
}
impl OAuthSessionStore for CustomStore {
    fn load(&mut self, k: &PendingKey) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
        Ok(self.pending.get(k).cloned())
    }
    fn save(&mut self, k: &PendingKey, b: &OAuthStoredBytes) -> Result<(), OAuthStoreFailure> {
        self.pending.insert(k.clone(), b.clone());
        Ok(())
    }
    fn remove(&mut self, k: &PendingKey) -> Result<(), OAuthStoreFailure> {
        self.pending.remove(k);
        Ok(())
    }
    fn read_active(&mut self) -> Result<Versioned<Occupant>, OAuthStoreFailure> {
        Ok(self.active.clone())
    }
    fn replace_active(
        &mut self,
        expected: SessionRevision,
        next: Occupant,
    ) -> Result<SessionRevision, OAuthStoreFailure> {
        if self.active.revision != expected {
            return Err(OAuthStoreFailure::superseded(
                expected,
                self.active.revision,
            ));
        }
        let next_rev = expected.next().ok_or(OAuthStoreFailure::InvalidBytes)?;
        self.active = Versioned::new(next_rev, next);
        Ok(next_rev)
    }
    fn clear_active(
        &mut self,
        expected: SessionRevision,
    ) -> Result<SessionRevision, OAuthStoreFailure> {
        if self.active.revision != expected {
            return Err(OAuthStoreFailure::superseded(
                expected,
                self.active.revision,
            ));
        }
        match self.active.value {
            Occupant::Vacant => Ok(expected),
            Occupant::Session(_) => {
                let next_rev = expected.next().ok_or(OAuthStoreFailure::InvalidBytes)?;
                self.active = Versioned::new(next_rev, Occupant::Vacant);
                Ok(next_rev)
            }
        }
    }
    fn lock_refresh(&mut self, _: Duration) -> Result<RefreshLockGuard, OAuthStoreFailure> {
        Ok(RefreshLockGuard::new(|| {}))
    }
    fn read_nonce(&mut self, key: &NonceKey) -> Result<Option<DpopNonce>, OAuthStoreFailure> {
        Ok(self.nonces.get(key).cloned())
    }
    fn write_nonce(&mut self, key: &NonceKey, nonce: &DpopNonce) -> Result<(), OAuthStoreFailure> {
        self.nonces.insert(key.clone(), nonce.clone());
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
        neco_atproto::HttpUrl::parse("http://127.0.0.1:5555/callback").unwrap(),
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
    let resource = neco_atproto::HttpUrl::parse(&format!(
        "{}xrpc/com.atproto.server.getSession",
        s.binding().resource().as_str()
    ))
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
        neco_atproto::HttpUrl::parse("https://pds.example").unwrap(),
        "secret-access".into(),
        None,
    )
    .unwrap();
    let mut store = CustomStore::default();
    let rev = store.read_active().unwrap().revision;
    store.replace_active(rev, Occupant::Session(s)).unwrap();
    let Occupant::Session(loaded) = store.read_active().unwrap().value else {
        panic!("expected session");
    };
    assert_eq!(loaded.credential().auth_scheme(), "Bearer");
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
            neco_atproto::HttpUrl::parse("https://pds.example/xrpc/test?secret-query=1").unwrap(),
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
        neco_atproto::HttpUrl::parse("http://127.0.0.1:5555/callback").unwrap(),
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
