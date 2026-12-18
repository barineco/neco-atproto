use super::metadata::ServerOrigin;
use super::nonce::{NonceAccess, StoreNonces};
use super::slot::{Occupant, RefreshLockGuard, SessionRevision, Versioned};
use super::store::{NonceKey, PendingKey};
use super::values::{DpopNonce, DpopNonceNamespace, NonceWire, Nonces};
use super::*;
use crate::credentials::{RefreshState, StoredSession};
use crate::refresh_exchange::{ExchangeReport, RefreshExchange};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
use url::Url;

struct Store {
    pending: BTreeMap<PendingKey, OAuthStoredBytes>,
    active: Versioned<Occupant>,
    nonces: BTreeMap<NonceKey, DpopNonce>,
    saves: Vec<(&'static str, Value)>,
    nonce_writes: usize,
    fail_active: bool,
    fail_replacement: bool,
    fail_nonce_write: bool,
    supersede_once: Option<StoredSession>,
}
impl Default for Store {
    fn default() -> Self {
        Self {
            pending: BTreeMap::new(),
            active: Versioned::new(SessionRevision::new(1, 1), Occupant::Vacant),
            nonces: BTreeMap::new(),
            saves: Vec::new(),
            nonce_writes: 0,
            fail_active: false,
            fail_replacement: false,
            fail_nonce_write: false,
            supersede_once: None,
        }
    }
}
impl Store {
    fn active_session(&self) -> Option<&StoredSession> {
        match &self.active.value {
            Occupant::Vacant => None,
            Occupant::Session(session) => Some(session),
        }
    }
    fn active_bytes(&self) -> Option<OAuthStoredBytes> {
        self.active_session().map(|session| {
            StoredSession::encode_record(self.active.revision, &Occupant::Session(session.clone()))
                .unwrap()
        })
    }
    fn nonce_text(&self, origin: &str, namespace: DpopNonceNamespace) -> Option<&str> {
        let key = NonceKey::from_origin_str(origin, namespace).ok()?;
        self.nonces.get(&key).map(DpopNonce::text)
    }
}
impl OAuthSessionStore for Store {
    fn load(&mut self, k: &PendingKey) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
        Ok(self.pending.get(k).cloned())
    }
    fn save(&mut self, k: &PendingKey, b: &OAuthStoredBytes) -> Result<(), OAuthStoreFailure> {
        let v: Value = serde_json::from_slice(b.as_bytes()).unwrap();
        self.saves.push(("pending", v));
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
        if let Some(other) = self.supersede_once.take() {
            let next_rev = self.active.revision.next().unwrap();
            self.active = Versioned::new(next_rev, Occupant::Session(other));
            return Err(OAuthStoreFailure::superseded(expected, next_rev));
        }
        if self.active.revision != expected {
            return Err(OAuthStoreFailure::superseded(
                expected,
                self.active.revision,
            ));
        }
        if self.fail_active && matches!(self.active.value, Occupant::Vacant) {
            return Err(OAuthStoreFailure::io(
                OAuthStoreOperation::ReplaceActive,
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, "fail active"),
            ));
        }
        if self.fail_replacement
            && matches!(
                self.active.value,
                Occupant::Session(ref current)
                    if matches!(current.refresh_state(), RefreshState::Consumed)
            )
            && matches!(
                next,
                Occupant::Session(ref replacement)
                    if matches!(replacement.refresh_state(), RefreshState::Available(_))
            )
        {
            return Err(OAuthStoreFailure::io(
                OAuthStoreOperation::ReplaceActive,
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, "fail replacement"),
            ));
        }
        let encoded = StoredSession::encode_record(expected, &next).unwrap();
        let v: Value = serde_json::from_slice(encoded.as_bytes()).unwrap();
        self.saves.push(("active", v));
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
    fn lock_refresh(
        &mut self,
        _: std::time::Duration,
    ) -> Result<RefreshLockGuard, OAuthStoreFailure> {
        Ok(RefreshLockGuard::new(|| {}))
    }
    fn read_nonce(&mut self, key: &NonceKey) -> Result<Option<DpopNonce>, OAuthStoreFailure> {
        Ok(self.nonces.get(key).cloned())
    }
    fn write_nonce(&mut self, key: &NonceKey, nonce: &DpopNonce) -> Result<(), OAuthStoreFailure> {
        if self.fail_nonce_write || self.fail_active {
            return Err(OAuthStoreFailure::io(
                OAuthStoreOperation::WriteNonce,
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, "fail nonce write"),
            ));
        }
        self.nonce_writes += 1;
        self.nonces.insert(key.clone(), nonce.clone());
        Ok(())
    }
}
#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}
impl Reply {
    fn json(status: u16, v: Value) -> Self {
        Self {
            status,
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("DPoP-Nonce".into(), "server-nonce".into()),
            ],
            body: serde_json::to_vec(&v).unwrap(),
        }
    }
}
#[derive(Clone, Debug)]
struct Observed {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    tls_server_name: String,
}
struct Server {
    address: SocketAddr,
    observations: Arc<Mutex<Vec<Observed>>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}
impl Server {
    fn new(handler: impl Fn(&Observed) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let certificate = rustls::pki_types::CertificateDer::from(
            include_bytes!("../../tests/fixtures/oauth-tls/server.der").to_vec(),
        );
        let private_key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                include_bytes!("../../tests/fixtures/oauth-tls/server-key.der").to_vec(),
            ));
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap(),
        );
        let observations = Arc::new(Mutex::new(Vec::new()));
        let output = observations.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let join = thread::spawn(move || {
            while !stopped.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        stream
                            .set_write_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let connection = rustls::ServerConnection::new(config.clone()).unwrap();
                        let mut stream = rustls::StreamOwned::new(connection, stream);
                        let mut b = Vec::new();
                        let mut chunk = [0; 4096];
                        let end = loop {
                            let n = stream.read(&mut chunk).unwrap();
                            if n == 0 {
                                return;
                            }
                            b.extend_from_slice(&chunk[..n]);
                            if let Some(i) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                                break i + 4;
                            }
                            assert!(b.len() < 65536);
                        };
                        let head = String::from_utf8(b[..end].to_vec()).unwrap();
                        let mut lines = head.split("\r\n");
                        let mut first = lines.next().unwrap().split(' ');
                        let method = first.next().unwrap().to_string();
                        let target = first.next().unwrap().to_string();
                        let headers = lines
                            .filter_map(|l| l.split_once(':'))
                            .map(|(n, v)| (n.to_ascii_lowercase(), v.trim().to_string()))
                            .collect::<BTreeMap<_, _>>();
                        let length = headers
                            .get("content-length")
                            .map_or(0, |s| s.parse::<usize>().unwrap());
                        while b.len() - end < length {
                            let n = stream.read(&mut chunk).unwrap();
                            assert!(n > 0);
                            b.extend_from_slice(&chunk[..n]);
                        }
                        let obs = Observed {
                            method,
                            target,
                            headers,
                            body: b[end..end + length].to_vec(),
                            tls_server_name: stream.conn.server_name().unwrap().to_owned(),
                        };
                        assert_eq!(obs.headers["host"], obs.tls_server_name);
                        if obs.headers.contains_key("dpop") {
                            claims(&obs);
                        }
                        let reply = handler(&obs);
                        output.lock().unwrap().push(obs);
                        let mut wire = format!(
                            "HTTP/1.1 {} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                            reply.status,
                            reply.body.len()
                        );
                        for (n, v) in reply.headers {
                            wire.push_str(&format!("{n}: {v}\r\n"));
                        }
                        wire.push_str("\r\n");
                        stream.write_all(wire.as_bytes()).unwrap();
                        stream.write_all(&reply.body).unwrap();
                        stream.flush().unwrap();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1))
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        });
        Self {
            address,
            observations,
            stop,
            join: Some(join),
        }
    }
    fn observed(&self) -> Vec<Observed> {
        self.observations.lock().unwrap().clone()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let result = self.join.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap();
        }
    }
}
fn configuration() -> necoherence::network_effect::HostConfiguration {
    necoherence::network_effect::HostConfiguration {
        request_body_limit: 65536u64.into(),
        response_body_limit: 65536u64.into(),
        cancellation: None,
        monotonic_clock: None,
    }
}
fn client() -> OAuthClient {
    OAuthClient::loopback(
        crate::http_url::HttpUrl::parse("http://127.0.0.1:8181/callback").unwrap(),
        vec!["atproto".into(), "transition:generic".into()],
    )
    .unwrap()
}
fn subject(resource: &str) -> OAuthLoginSubject {
    use neco_atproto_identity::{
        fixture::FixtureIdentityTransport, IdentityResolver, ResolutionEnvironment,
        ResolutionObservation, ResolvingIdentity, SourceKind,
    };
    let did = "did:plc:abcdefghijklmnopqrstuvwx";
    let document = json!({"id":did,"service":[{"id":format!("{did}#atproto_pds"),"type":"AtprotoPersonalDataServer","serviceEndpoint":resource}]});
    let mut dids = BTreeMap::new();
    dids.insert(
        did.into(),
        Ok(ResolutionObservation::new(
            "resolve",
            "fixture",
            serde_json::to_vec(&document).unwrap(),
            SourceKind::Fixture,
        )),
    );
    let mut resolver = ResolvingIdentity::new(
        FixtureIdentityTransport::new(BTreeMap::new(), dids),
        ResolutionEnvironment::Public,
    );
    OAuthLoginSubject {
        identity: resolver
            .resolve_identity(&neco_atproto_core::AtIdentifier::Did(
                neco_atproto_core::Did::new(did).unwrap(),
            ))
            .unwrap(),
        login_hint: did.into(),
    }
}
fn metadata() -> Value {
    json!({"issuer":"https://auth.example","authorization_endpoint":"https://auth.example/authorize","token_endpoint":"https://tokens.example/oauth/exchange?aud=secret-query#fragment","pushed_authorization_request_endpoint":"https://auth.example/par","response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none","private_key_jwt"],"token_endpoint_auth_signing_alg_values_supported":["ES256"],"scopes_supported":["atproto"],"authorization_response_iss_parameter_supported":true,"require_pushed_authorization_requests":true,"client_id_metadata_document_supported":true,"dpop_signing_alg_values_supported":["ES256"]})
}
fn token() -> Value {
    json!({"access_token":"access-secret-marker","refresh_token":"refresh-secret-marker","token_type":"DPoP","sub":"did:plc:abcdefghijklmnopqrstuvwx","scope":"atproto transition:generic"})
}
struct Fixture {
    auth: Server,
    resource: Server,
    http: OAuthHttpClient,
}
impl Fixture {
    fn new(meta: Value, token_value: Value, same_origin: bool, nonce_challenges: bool) -> Self {
        let issuer = if same_origin {
            "https://pds.example"
        } else {
            "https://auth.example"
        };
        let mut meta = meta;
        meta["issuer"] = json!(issuer);
        let counts = Arc::new(Mutex::new(BTreeMap::<String, usize>::new()));
        let count = counts.clone();
        let par_binding = Mutex::new(None::<BTreeMap<String, String>>);
        let auth = Server::new(move |r| {
            if r.target
                .starts_with("/.well-known/oauth-authorization-server")
            {
                return Reply::json(200, meta.clone());
            }
            let mut count = count.lock().unwrap();
            let c = count.entry(r.target.clone()).or_default();
            *c += 1;
            if nonce_challenges && *c == 1 {
                return Reply::json(400, json!({"error":"use_dpop_nonce"}));
            }
            if r.target.starts_with("/par") {
                let form = url::form_urlencoded::parse(&r.body)
                    .into_owned()
                    .collect::<BTreeMap<_, _>>();
                assert_eq!(form["response_type"], "code");
                assert_eq!(form["code_challenge_method"], "S256");
                assert!(form["scope"].split(' ').any(|scope| scope == "atproto"));
                *par_binding.lock().unwrap() = Some(form);
                Reply::json(
                    201,
                    json!({"request_uri":"urn:ietf:params:oauth:request_uri:request-123","expires_in":90}),
                )
            } else {
                let form = url::form_urlencoded::parse(&r.body)
                    .into_owned()
                    .collect::<BTreeMap<_, _>>();
                let binding = par_binding.lock().unwrap();
                let binding = binding.as_ref().unwrap();
                let client_matches = form.get("client_id") == binding.get("client_id");
                let valid = match form.get("grant_type").map(String::as_str) {
                    Some("authorization_code") => {
                        let verifier = form.get("code_verifier");
                        client_matches
                            && form.get("redirect_uri") == binding.get("redirect_uri")
                            && form.get("code").map(String::as_str) == Some("code-secret-marker")
                            && verifier.is_some_and(|verifier| {
                                let digest = ring::digest::digest(
                                    &ring::digest::SHA256,
                                    verifier.as_bytes(),
                                );
                                Some(neco_base64::encode_url(digest.as_ref())).as_ref()
                                    == binding.get("code_challenge")
                            })
                    }
                    Some("refresh_token") => {
                        client_matches
                            && form.get("refresh_token").map(String::as_str)
                                == token_value["refresh_token"].as_str()
                    }
                    _ => false,
                };
                if valid {
                    Reply::json(200, token_value.clone())
                } else {
                    Reply::json(400, json!({"error":"invalid_grant"}))
                }
            }
        });
        let issuer = issuer.to_owned();
        let resource = Server::new(move |r| {
            if r.target == "/.well-known/oauth-protected-resource" {
                Reply::json(
                    200,
                    json!({"resource":"https://pds.example","authorization_servers":[issuer]}),
                )
            } else {
                let mut reply = Reply::json(200, json!({"ok":true}));
                reply.headers[1].1 = "resource-nonce".into();
                reply
            }
        });
        let http = fixture_http();
        http.routes.insert("auth.example".into(), auth.address);
        http.routes.insert("tokens.example".into(), auth.address);
        http.routes.insert("pds.example".into(), resource.address);
        Self {
            auth,
            resource,
            http,
        }
    }
    fn begin(&mut self, s: &mut Store) -> OAuthAuthorization {
        oauth_begin(
            &mut self.http,
            s,
            subject("https://pds.example"),
            client(),
            OAuthExecutionControl::default(),
        )
        .unwrap()
    }
    fn complete(&mut self, s: &mut Store, a: &OAuthAuthorization) -> StoredSession {
        let pending = s.pending.get(a.pending.store_key()).unwrap();
        let p: Value = serde_json::from_slice(pending.as_bytes()).unwrap();
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("state", p["state"].as_str().unwrap())
            .append_pair("iss", p["issuer"].as_str().unwrap())
            .append_pair("code", "code-secret-marker")
            .finish();
        oauth_complete(
            &mut self.http,
            s,
            &a.pending,
            &query,
            OAuthExecutionControl::default(),
        )
        .unwrap()
    }
}
fn claims(r: &Observed) -> (Value, Value) {
    let proof = &r.headers["dpop"];
    let parts = proof.split('.').collect::<Vec<_>>();
    assert_eq!(parts.len(), 3);
    let header: Value =
        serde_json::from_slice(&neco_base64::decode_url_strict(parts[0]).unwrap()).unwrap();
    let claims: Value =
        serde_json::from_slice(&neco_base64::decode_url_strict(parts[1]).unwrap()).unwrap();
    let mut point = vec![4];
    point.extend(neco_base64::decode_url_strict(header["jwk"]["x"].as_str().unwrap()).unwrap());
    point.extend(neco_base64::decode_url_strict(header["jwk"]["y"].as_str().unwrap()).unwrap());
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, point)
        .verify(
            format!("{}.{}", parts[0], parts[1]).as_bytes(),
            &neco_base64::decode_url_strict(parts[2]).unwrap(),
        )
        .unwrap();
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["typ"], "dpop+jwt");
    assert_eq!(claims["htm"], r.method);
    assert!(claims["iat"].as_u64().unwrap() > 0);
    let mut target = Url::parse(&format!("https://{}{}", r.headers["host"], r.target)).unwrap();
    target.set_query(None);
    assert_eq!(claims["htu"], target.as_str());
    (header, claims)
}

#[test]
fn oauth_protocol_roundtrip_proofs_and_sequential_refresh() {
    let mut f = Fixture::new(metadata(), token(), false, true);
    let mut s = Store::default();
    let a = f.begin(&mut s);
    assert_eq!(s.saves.len(), 2);
    assert!(s.saves.iter().all(|(slot, _)| *slot == "pending"));
    let pending = &s.saves[0].1;
    let par = f
        .auth
        .observed()
        .into_iter()
        .filter(|r| r.target == "/par")
        .collect::<Vec<_>>();
    assert_eq!(par.len(), 2);
    let form = url::form_urlencoded::parse(&par[0].body)
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    assert_eq!(form["response_type"], "code");
    assert_eq!(form["code_challenge_method"], "S256");
    assert_eq!(
        form["code_challenge"],
        dpop::hash(pending["verifier"].as_str().unwrap().as_bytes()).unwrap()
    );
    let redirect = a
        .authorization_url
        .as_url()
        .query_pairs()
        .into_owned()
        .collect::<BTreeMap<_, _>>();
    assert_eq!(redirect.len(), 2);
    assert!(redirect.contains_key("request_uri"));
    let active = f.complete(&mut s, &a);
    assert!(!s.pending.contains_key(a.pending.store_key()));
    assert_eq!(
        StoredSession::decode(OAuthNetwork::Public, &active.encode().unwrap())
            .unwrap()
            .encode()
            .unwrap()
            .as_bytes(),
        active.encode().unwrap().as_bytes()
    );
    let resource = oauth_resource(
        &mut f.http,
        &mut s,
        OAuthResourceRequest::new(
            OAuthNetwork::Public,
            "GET",
            crate::http_url::HttpUrl::parse("https://pds.example/xrpc/test?secret-query=1#frag")
                .unwrap(),
            vec![],
            vec![],
        )
        .unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    assert_eq!(resource.status, 200);
    let refreshed = oauth_refresh(&mut f.http, &mut s, OAuthExecutionControl::default())
        .unwrap()
        .accepted()
        .unwrap();
    assert!(matches!(
        refreshed.refresh_state(),
        RefreshState::Available(_)
    ));
    let auth = f.auth.observed();
    let signed = auth
        .iter()
        .filter(|r| r.headers.contains_key("dpop"))
        .collect::<Vec<_>>();
    let first = claims(signed[0]).0;
    let mut jtis = std::collections::BTreeSet::new();
    for r in signed {
        let (h, c) = claims(r);
        assert_eq!(h["jwk"], first["jwk"]);
        assert!(jtis.insert(c["jti"].as_str().unwrap().to_string()));
        assert_eq!(
            c["htu"],
            if r.target == "/par" {
                "https://auth.example/par"
            } else {
                "https://tokens.example/oauth/exchange"
            }
        );
        if r.target.starts_with("/oauth") {
            assert_eq!(r.target, "/oauth/exchange?aud=secret-query");
        }
    }
    let req = f
        .resource
        .observed()
        .into_iter()
        .find(|r| r.headers.contains_key("dpop"))
        .unwrap();
    let (h, c) = claims(&req);
    assert_eq!(h["jwk"], first["jwk"]);
    assert_eq!(c["ath"], dpop::hash(b"access-secret-marker").unwrap());
    assert_eq!(c["htu"], "https://pds.example/xrpc/test");
    assert_eq!(req.target, "/xrpc/test?secret-query=1");
    assert_eq!(req.headers["authorization"], "DPoP access-secret-marker");
    assert_eq!(
        oauth_abandon(&mut s, &a.pending).unwrap(),
        OAuthAbandonment::AlreadyTerminal
    );
}

#[test]
fn oauth_metadata_predicates_precede_posts() {
    for (field, value) in [
        ("issuer", json!("https://wrong.example")),
        ("token_endpoint", json!("http://tokens.example/token")),
        ("scopes_supported", json!([])),
        ("dpop_signing_alg_values_supported", json!([])),
        ("code_challenge_methods_supported", json!([])),
        ("require_pushed_authorization_requests", json!(false)),
    ] {
        let mut meta = metadata();
        meta[field] = value;
        let mut f = Fixture::new(meta, token(), false, false);
        if field == "issuer" {
            let auth = Server::new(|_| Reply::json(200, json!({"issuer":"https://wrong.example"})));
            f.http.routes.insert("auth.example".into(), auth.address);
            let failure = oauth_begin(
                &mut f.http,
                &mut Store::default(),
                subject("https://pds.example"),
                client(),
                OAuthExecutionControl::default(),
            )
            .unwrap_err();
            assert!(matches!(
                failure.dispatch,
                OAuthDispatchState::ResponseObserved { .. }
            ));
            assert!(auth.observed().iter().all(|r| r.method == "GET"));
        } else {
            assert!(oauth_begin(
                &mut f.http,
                &mut Store::default(),
                subject("https://pds.example"),
                client(),
                OAuthExecutionControl::default()
            )
            .is_err());
            assert!(f.auth.observed().iter().all(|r| r.method == "GET"));
        }
    }
}

#[test]
fn oauth_callback_and_token_mismatches_preclude_activation() {
    for field in ["state", "iss"] {
        let mut f = Fixture::new(metadata(), token(), false, false);
        let mut s = Store::default();
        let a = f.begin(&mut s);
        let p: Value = serde_json::from_slice(s.pending[a.pending.store_key()].as_bytes()).unwrap();
        let mut q = BTreeMap::from([
            ("state", p["state"].as_str().unwrap().to_owned()),
            ("iss", p["issuer"].as_str().unwrap().to_owned()),
            ("code", "secret-code".into()),
        ]);
        q.insert(field, "mismatch-secret".into());
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(q)
            .finish();
        assert!(oauth_complete(
            &mut f.http,
            &mut s,
            &a.pending,
            &query,
            OAuthExecutionControl::default()
        )
        .is_err());
        assert_eq!(
            f.auth
                .observed()
                .iter()
                .filter(|r| r.target.starts_with("/oauth"))
                .count(),
            0
        );
        assert!(s.active_session().is_none());
    }
    for (field, value) in [
        ("sub", "did:plc:zyxwvutsrqponmlkjihgfedc"),
        ("scope", "openid"),
        ("token_type", "Bearer"),
        ("iss", "https://wrong.example"),
        ("resource", "https://wrong.example"),
    ] {
        let mut t = token();
        t[field] = json!(value);
        let mut f = Fixture::new(metadata(), t, false, false);
        let mut s = Store::default();
        let a = f.begin(&mut s);
        let p: Value = serde_json::from_slice(s.pending[a.pending.store_key()].as_bytes()).unwrap();
        let q = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("state", p["state"].as_str().unwrap())
            .append_pair("iss", p["issuer"].as_str().unwrap())
            .append_pair("code", "code-secret-marker")
            .finish();
        let failure = oauth_complete(
            &mut f.http,
            &mut s,
            &a.pending,
            &q,
            OAuthExecutionControl::default(),
        )
        .unwrap_err();
        assert!(matches!(
            failure.dispatch,
            OAuthDispatchState::ResponseObserved { .. }
        ));
        assert!(s.active_session().is_none());
        assert!(s.pending.contains_key(a.pending.store_key()));
        assert!(oauth_complete(
            &mut f.http,
            &mut s,
            &a.pending,
            &q,
            OAuthExecutionControl::default()
        )
        .is_err());
        assert!(s.active_session().is_none());
        assert_eq!(
            f.auth
                .observed()
                .iter()
                .filter(|r| r.target.starts_with("/oauth"))
                .count(),
            2
        );
    }
}

#[test]
fn oauth_refresh_dispatch_consumes_token_even_on_save_failure() {
    let mut f = Fixture::new(metadata(), token(), false, false);
    let mut s = Store::default();
    let a = f.begin(&mut s);
    f.complete(&mut s, &a);
    let server = Server::new(|r| {
        if r.method == "GET" {
            Reply::json(200, metadata())
        } else {
            Reply::json(
                500,
                json!({"error":"server_error","secret":"response-secret-marker"}),
            )
        }
    });
    f.http.routes.insert("auth.example".into(), server.address);
    f.http
        .routes
        .insert("tokens.example".into(), server.address);
    let report = oauth_refresh(&mut f.http, &mut s, OAuthExecutionControl::default()).unwrap();
    let ExchangeReport::NotChallenged(RefreshExchange::Unknown(failure)) = report else {
        panic!("expected NotChallenged(Unknown), got {report:?}");
    };
    let after = s.active_bytes().unwrap();
    let rendered = format!(
        "{failure:?} {failure} {:?}",
        std::error::Error::source(&failure)
    );
    for secret in [
        "refresh-secret-marker",
        "response-secret-marker",
        "secret-query",
        "server-nonce",
    ] {
        assert!(!rendered.contains(secret));
    }
    assert!(matches!(
        oauth_refresh(&mut f.http, &mut s, OAuthExecutionControl::default())
            .unwrap_err()
            .kind,
        OAuthFailureKind::Consumed
    ));
    assert_eq!(
        server
            .observed()
            .iter()
            .filter(|r| r.method == "POST")
            .count(),
        1
    );
    assert_eq!(s.active_bytes().unwrap().as_bytes(), after.as_bytes());
}

#[test]
fn oauth_nonce_wire_is_canonical_and_namespaces_are_independent() {
    let origin = ServerOrigin::parse(OAuthNetwork::Public, "https://pds.example").unwrap();
    let mut n = Nonces::new();
    n.put(
        &origin,
        DpopNonceNamespace::Resource,
        DpopNonce::parse("resource-secret".into()).unwrap(),
    );
    n.put(
        &origin,
        DpopNonceNamespace::Authorization,
        DpopNonce::parse("auth-secret".into()).unwrap(),
    );
    let wire = serde_json::to_vec(&n.wire()).unwrap();
    let reversed = serde_json::from_slice::<Vec<NonceWire>>(&wire)
        .unwrap()
        .into_iter()
        .rev()
        .collect();
    let decoded = Nonces::decode(OAuthNetwork::Public, reversed, &origin, Some(&origin)).unwrap();
    assert_eq!(serde_json::to_vec(&decoded.wire()).unwrap(), wire);
    assert_eq!(
        decoded
            .get_by_key(
                &NonceKey::from_origin_str(
                    "https://pds.example",
                    DpopNonceNamespace::Authorization
                )
                .unwrap()
            )
            .map(DpopNonce::text),
        Some("auth-secret")
    );
    let mut duplicate: Vec<NonceWire> = serde_json::from_slice(&wire).unwrap();
    duplicate.push(NonceWire {
        origin: "https://pds.example:443".into(),
        namespace: DpopNonceNamespace::Authorization,
        value: "other".into(),
    });
    assert!(Nonces::decode(OAuthNetwork::Public, duplicate, &origin, Some(&origin)).is_err());
    for origin_text in [
        "http://pds.example",
        "https://wrong.example",
        "https://pds.example/path",
    ] {
        assert!(Nonces::decode(
            OAuthNetwork::Public,
            vec![NonceWire {
                origin: origin_text.into(),
                namespace: DpopNonceNamespace::Authorization,
                value: "nonce".into()
            }],
            &origin,
            Some(&origin)
        )
        .is_err());
    }
}

#[test]
fn oauth_deadline_cancellation_and_finite_contacts_fail_explicitly() {
    use super::runtime::{Finite, Runtime};
    let mut runtime = Runtime::default();
    runtime.finite = Some(Finite {
        monotonic: vec![
            Duration::ZERO,
            Duration::from_millis(70),
            Duration::from_millis(100),
        ]
        .into(),
        utc: Default::default(),
        entropy: Default::default(),
        identities: Default::default(),
    });
    let scope = runtime
        .enter(
            OAuthOperation::Refresh,
            OAuthExecutionControl {
                timeout: Duration::from_millis(100),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        runtime.remaining(&scope).unwrap(),
        Duration::from_millis(30)
    );
    assert_eq!(
        runtime.remaining(&scope).unwrap_err().kind,
        OAuthFailureKind::Deadline
    );
    assert_eq!(
        runtime.monotonic().unwrap_err().kind,
        OAuthFailureKind::Clock
    );
    assert_eq!(runtime.utc().unwrap_err().kind, OAuthFailureKind::Clock);
    assert_eq!(
        runtime.random(24).unwrap_err().kind,
        OAuthFailureKind::Entropy
    );
    assert_eq!(
        runtime.identity().unwrap_err().kind,
        OAuthFailureKind::Identity
    );
    let mut f = Fixture::new(metadata(), token(), false, false);
    let signal = OAuthCancellationSignal::default();
    signal.cancel();
    let failure = oauth_begin(
        &mut f.http,
        &mut Store::default(),
        subject("https://pds.example"),
        client(),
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
    assert!(f.auth.observed().is_empty());
    assert!(f.resource.observed().is_empty());
}

#[test]
fn oauth_nonce_headers_and_challenges_are_checked() {
    let r = OAuthResponse {
        status: 401,
        headers: vec![
            ("dpop-nonce".into(), b"n".to_vec()),
            ("DPOP-NONCE".into(), b"n".to_vec()),
        ],
        body: vec![],
        dispatch: OAuthDispatchState::NotStarted,
        server: None,
    };
    let mut n = Nonces::new();
    let origin = ServerOrigin::parse(OAuthNetwork::Public, "https://a.example").unwrap();
    n.put(
        &origin,
        DpopNonceNamespace::Authorization,
        DpopNonce::parse("n".into()).unwrap(),
    );
    for v in [
        "Basic, DPoP error=\"use_dpop_nonce\"",
        "Basic,DPoP error=use_dpop_nonce",
        "Basic , DPoP error=use_dpop_nonce",
    ] {
        let mut r = r.clone();
        r.headers
            .push(("www-authenticate".into(), v.as_bytes().into()));
        assert!(super::protocol::test_challenge(&r));
    }
    assert!(super::protocol::test_nonce(&r).is_ok());
    let mut r = r;
    r.headers[1].1 = b"other-secret".to_vec();
    assert!(super::protocol::test_nonce(&r).is_err());
    r.headers.clear();
    assert!(super::protocol::test_nonce(&r).is_err());
}

#[test]
fn oauth_store_failures_preserve_single_use_and_dispatch_provenance() {
    let mut f = Fixture::new(metadata(), token(), false, false);
    let mut s = Store::default();
    let a = f.begin(&mut s);
    s.fail_active = true;
    let p: Value = serde_json::from_slice(s.pending[a.pending.store_key()].as_bytes()).unwrap();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("state", p["state"].as_str().unwrap())
        .append_pair("iss", p["issuer"].as_str().unwrap())
        .append_pair("code", "code-secret-marker")
        .finish();
    let failure = oauth_complete(
        &mut f.http,
        &mut s,
        &a.pending,
        &query,
        OAuthExecutionControl::default(),
    )
    .unwrap_err();
    assert_eq!(failure.kind, OAuthFailureKind::Store);
    assert_eq!(
        failure.cause.io_kind,
        Some(std::io::ErrorKind::PermissionDenied)
    );
    assert!(matches!(
        failure.dispatch,
        OAuthDispatchState::ResponseObserved { status: 200, .. }
    ));
    assert!(s.pending.contains_key(a.pending.store_key()));
    let mut f = Fixture::new(metadata(), token(), false, false);
    let mut s = Store::default();
    let a = f.begin(&mut s);
    f.complete(&mut s, &a);
    s.fail_replacement = true;
    let failure = oauth_refresh(&mut f.http, &mut s, OAuthExecutionControl::default()).unwrap_err();
    assert_eq!(failure.kind, OAuthFailureKind::Store);
    assert!(matches!(
        failure.dispatch,
        OAuthDispatchState::ResponseObserved { status: 200, .. }
    ));
    let count = f
        .auth
        .observed()
        .iter()
        .filter(|r| r.method == "POST")
        .count();
    assert_eq!(
        oauth_refresh(&mut f.http, &mut s, OAuthExecutionControl::default())
            .unwrap_err()
            .kind,
        OAuthFailureKind::Consumed
    );
    assert_eq!(
        f.auth
            .observed()
            .iter()
            .filter(|r| r.method == "POST")
            .count(),
        count
    );
}
#[test]
fn oauth_refresh_metadata_and_deadline_preserve_available_token() {
    let mut f = Fixture::new(metadata(), token(), false, false);
    let mut s = Store::default();
    let a = f.begin(&mut s);
    f.complete(&mut s, &a);
    let before = s.active_bytes().unwrap();
    let mut bad = metadata();
    bad["issuer"] = json!("https://wrong.example");
    let server = Server::new(move |_| Reply::json(200, bad.clone()));
    f.http.routes.insert("auth.example".into(), server.address);
    assert!(oauth_refresh(&mut f.http, &mut s, OAuthExecutionControl::default()).is_err());
    assert_eq!(s.active_bytes().unwrap().as_bytes(), before.as_bytes());
    assert!(server.observed().iter().all(|r| r.method == "GET"));
    f.http.routes.insert("auth.example".into(), f.auth.address);
    f.http.runtime.finite = Some(runtime::Finite {
        monotonic: vec![
            Duration::ZERO,
            Duration::from_millis(50),
            Duration::from_millis(60),
            Duration::from_millis(100),
        ]
        .into(),
        utc: vec![100].into(),
        entropy: vec![vec![3; 24]].into(),
        identities: vec![[1; 24]].into(),
    });
    let count = f
        .auth
        .observed()
        .iter()
        .filter(|r| r.method == "POST")
        .count();
    let failure = oauth_refresh(
        &mut f.http,
        &mut s,
        OAuthExecutionControl {
            timeout: Duration::from_millis(100),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(failure.kind, OAuthFailureKind::Deadline);
    assert_eq!(s.active_bytes().unwrap().as_bytes(), before.as_bytes());
    assert_eq!(
        f.auth
            .observed()
            .iter()
            .filter(|r| r.method == "POST")
            .count(),
        count
    );
}
#[test]
fn oauth_same_origin_nonce_namespaces_drive_separate_proofs() {
    let mut f = Fixture::new(metadata(), token(), false, false);
    let mut s = Store::default();
    let a = f.begin(&mut s);
    let mut active = f.complete(&mut s, &a);
    let origin = ServerOrigin::parse(OAuthNetwork::Public, "https://pds.example").unwrap();
    let crate::credentials::SessionCredential::OAuthDpop(d) = &mut active.credential else {
        panic!()
    };
    d.issuer = origin.clone();
    let rev = s.read_active().unwrap().revision;
    s.replace_active(rev, Occupant::Session(active)).unwrap();
    s.nonces.clear();
    s.write_nonce(
        &NonceKey::from_origin_str("https://pds.example", DpopNonceNamespace::Authorization)
            .unwrap(),
        &DpopNonce::parse("authorization-nonce".into()).unwrap(),
    )
    .unwrap();
    s.write_nonce(
        &NonceKey::from_origin_str("https://pds.example", DpopNonceNamespace::Resource).unwrap(),
        &DpopNonce::parse("resource-nonce".into()).unwrap(),
    )
    .unwrap();
    let mut meta = metadata();
    meta["issuer"] = json!("https://pds.example");
    let server = Server::new(move |r| {
        if r.method == "GET" && r.target.starts_with("/.well-known/") {
            Reply::json(200, meta.clone())
        } else if r.method == "POST" {
            Reply::json(200, token())
        } else {
            let mut reply = Reply::json(200, json!({"ok":true}));
            reply.headers[1].1 = "new-resource-nonce".into();
            reply
        }
    });
    f.http.routes.insert("pds.example".into(), server.address);
    f.http
        .routes
        .insert("tokens.example".into(), server.address);
    oauth_resource(
        &mut f.http,
        &mut s,
        OAuthResourceRequest::new(
            OAuthNetwork::Public,
            "GET",
            crate::http_url::HttpUrl::parse("https://pds.example/xrpc/test").unwrap(),
            vec![],
            vec![],
        )
        .unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    oauth_refresh(&mut f.http, &mut s, OAuthExecutionControl::default())
        .unwrap()
        .accepted()
        .unwrap();
    let requests = server.observed();
    let resource = requests.iter().find(|r| r.target == "/xrpc/test").unwrap();
    let refresh = requests.iter().find(|r| r.method == "POST").unwrap();
    assert_eq!(claims(resource).1["nonce"], "resource-nonce");
    assert_eq!(claims(refresh).1["nonce"], "authorization-nonce");
    assert!(s.active_session().is_some());
    assert_eq!(
        s.nonce_text("https://pds.example", DpopNonceNamespace::Resource),
        Some("new-resource-nonce")
    );
    assert_eq!(
        s.nonce_text("https://pds.example", DpopNonceNamespace::Authorization),
        Some("server-nonce")
    );
}
#[test]
fn oauth_http_redirect_body_limit_and_tls_failures_are_bounded() {
    for reply in [
        Reply {
            status: 302,
            headers: vec![(
                "location".into(),
                "https://secret.example/query?secret=1".into(),
            )],
            body: vec![],
        },
        Reply {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: vec![b'x'; 65537],
        },
        Reply {
            status: 200,
            headers: vec![("content-encoding".into(), "gzip".into())],
            body: b"secret-body".to_vec(),
        },
    ] {
        let server = Server::new(move |_| reply.clone());
        let mut http = fixture_http();
        http.routes.insert("pds.example".into(), server.address);
        let mut store = Store::default();
        let result = oauth_begin(
            &mut http,
            &mut store,
            subject("https://pds.example"),
            client(),
            OAuthExecutionControl::default(),
        );
        assert!(result.is_err());
        assert_eq!(server.observed().len(), 1);
        assert!(store.saves.is_empty());
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut b = [0; 4096];
        let _request_length = socket.read(&mut b).unwrap();
        socket
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
    });
    let mut http = fixture_http();

    http.routes.insert("pds.example".into(), address);
    let scope = http
        .runtime
        .enter(OAuthOperation::Begin, OAuthExecutionControl::default())
        .unwrap();
    let failure = http
        .execute(
            &scope,
            OAuthStage::ResourceMetadata,
            http::Request {
                method: reqwest::Method::GET,
                target: Url::parse("https://pds.example/").unwrap(),
                headers: vec![],
                body: vec![],
            },
        )
        .unwrap_err();
    peer.join().unwrap();
    assert_eq!(failure.cause.tls_stage, Some(OAuthTlsStage::Handshake));
    assert!(matches!(
        failure.dispatch,
        OAuthDispatchState::Dispatched { .. }
    ));
}

#[test]
fn oauth_wire_rejects_invalid_semantic_values_and_retains_par_receipt() {
    let mut f = Fixture::new(metadata(), token(), false, false);
    let mut s = Store::default();
    let a = f.begin(&mut s);
    assert_eq!(s.saves[0].1["receipt"], Value::Null);
    assert_eq!(s.saves[1].1["receipt"]["expires_in"], 90);
    let session = f.complete(&mut s, &a);
    let original: Value = serde_json::from_slice(session.encode().unwrap().as_bytes()).unwrap();
    for (pointer, value) in [
        ("/session/did", json!("invalid-secret-did")),
        ("/session/resource", json!("http://pds.example")),
        (
            "/session/credential/issuer",
            json!("https://auth.example/path"),
        ),
        ("/session/credential/scope", json!(["openid"])),
        ("/session/credential/key", json!("invalid-secret-key")),
        ("/session/credential/access", json!("invalid secret access")),
        (
            "/session/credential/client_id",
            json!("http://notlocalhost"),
        ),
    ] {
        let mut wire = original.clone();
        *wire.pointer_mut(pointer).unwrap() = value;
        let b = OAuthStoredBytes::from_bytes(serde_json::to_vec(&wire).unwrap()).unwrap();
        let failure = StoredSession::decode(OAuthNetwork::Public, &b).unwrap_err();
        assert!(!format!("{failure:?} {failure}").contains("invalid-secret"));
    }
    assert_eq!(
        StoredSession::decode(OAuthNetwork::Public, &session.encode().unwrap())
            .unwrap()
            .encode()
            .unwrap()
            .as_bytes(),
        session.encode().unwrap().as_bytes()
    );
    let hosted = OAuthClient::hosted(
        OAuthNetwork::Public,
        crate::http_url::HttpUrl::parse("https://client.example/metadata.json").unwrap(),
        crate::http_url::HttpUrl::parse("https://client.example/callback").unwrap(),
        vec!["atproto".into()],
    )
    .unwrap();
    assert_eq!(hosted.id().as_str(), "https://client.example/metadata.json");
    assert!(OAuthClient::hosted(
        OAuthNetwork::Public,
        crate::http_url::HttpUrl::parse("https://client.example:8443/metadata.json").unwrap(),
        crate::http_url::HttpUrl::parse("https://client.example/callback").unwrap(),
        vec!["atproto".into()]
    )
    .is_err());
}
#[test]
fn oauth_resource_nonce_challenge_retries_once_and_saves_final_nonce() {
    for repeated in [false, true] {
        let mut f = Fixture::new(metadata(), token(), false, false);
        let mut s = Store::default();
        let a = f.begin(&mut s);
        f.complete(&mut s, &a);
        let count = Arc::new(Mutex::new(0usize));
        let seen = count.clone();
        let server = Server::new(move |_| {
            let mut n = seen.lock().unwrap();
            *n += 1;
            let challenge = *n == 1 || repeated;
            let mut r = Reply::json(if challenge { 401 } else { 200 }, json!({"ok":!challenge}));
            r.headers[1].1 = format!("resource-nonce-{n}");
            if challenge {
                r.headers.push((
                    "www-authenticate".into(),
                    "Basic, DPoP error=\"use_dpop_nonce\"".into(),
                ));
            }
            r
        });
        f.http.routes.insert("pds.example".into(), server.address);
        let r = oauth_resource(
            &mut f.http,
            &mut s,
            OAuthResourceRequest::new(
                OAuthNetwork::Public,
                "GET",
                crate::http_url::HttpUrl::parse("https://pds.example/xrpc/test").unwrap(),
                vec![],
                vec![],
            )
            .unwrap(),
            OAuthExecutionControl::default(),
        )
        .unwrap();
        assert_eq!(r.status, if repeated { 401 } else { 200 });
        let requests = server.observed();
        assert_eq!(requests.len(), 2);
        assert!(claims(&requests[0]).1.get("nonce").is_none());
        assert_eq!(claims(&requests[1]).1["nonce"], "resource-nonce-1");
        assert!(s.active_session().is_some());
        assert_eq!(
            s.nonce_text("https://pds.example", DpopNonceNamespace::Resource),
            Some("resource-nonce-2")
        );
    }
}
#[test]
fn oauth_refresh_later_dispatch_uses_only_replacement_token() {
    let mut f = Fixture::new(metadata(), token(), false, false);
    let mut s = Store::default();
    let a = f.begin(&mut s);
    f.complete(&mut s, &a);
    let count = Arc::new(Mutex::new(0usize));
    let seen = count.clone();
    let server = Server::new(move |r| {
        if r.method == "GET" {
            Reply::json(200, metadata())
        } else {
            let mut n = seen.lock().unwrap();
            *n += 1;
            let mut t = token();
            t["refresh_token"] = json!(format!("replacement-token-{n}"));
            Reply::json(200, t)
        }
    });
    f.http.routes.insert("auth.example".into(), server.address);
    f.http
        .routes
        .insert("tokens.example".into(), server.address);
    let first = oauth_refresh(&mut f.http, &mut s, OAuthExecutionControl::default())
        .unwrap()
        .accepted()
        .unwrap();
    assert!(matches!(first.refresh_state(), RefreshState::Available(_)));
    let second = oauth_refresh(&mut f.http, &mut s, OAuthExecutionControl::default())
        .unwrap()
        .accepted()
        .unwrap();
    assert!(matches!(second.refresh_state(), RefreshState::Available(_)));
    let posts = server
        .observed()
        .into_iter()
        .filter(|r| r.method == "POST")
        .collect::<Vec<_>>();
    assert_eq!(posts.len(), 2);
    let values = posts
        .iter()
        .map(|r| {
            url::form_urlencoded::parse(&r.body)
                .into_owned()
                .collect::<BTreeMap<_, _>>()["refresh_token"]
                .clone()
        })
        .collect::<Vec<_>>();
    assert_eq!(values, vec!["refresh-secret-marker", "replacement-token-1"]);
}
#[test]
fn oauth_resource_metadata_rejections_dispatch_no_posts() {
    for v in [
        json!({"resource":"https://wrong.example","authorization_servers":["https://auth.example"]}),
        json!({"resource":"https://pds.example","authorization_servers":[]}),
        json!({"resource":"https://pds.example","authorization_servers":["http://auth.example"]}),
    ] {
        let server = Server::new(move |_| Reply::json(200, v.clone()));
        let mut f = Fixture::new(metadata(), token(), false, false);
        f.http.routes.insert("pds.example".into(), server.address);
        let mut s = Store::default();
        assert!(oauth_begin(
            &mut f.http,
            &mut s,
            subject("https://pds.example"),
            client(),
            OAuthExecutionControl::default()
        )
        .is_err());
        assert!(f.auth.observed().is_empty());
        assert!(s.saves.is_empty());
    }
}

fn fixture_http() -> OAuthHttpClient {
    let mut http = OAuthHttpClient::new(
        OAuthNetwork::Public,
        configuration(),
        Duration::from_secs(1),
    )
    .unwrap();
    http.test_root = Some(include_bytes!("../../tests/fixtures/oauth-tls/ca.der").to_vec());
    http
}

#[test]
fn oauth_nonce_alphabet_rejects_header_and_wire_quote_backslash() {
    let origin = ServerOrigin::parse(OAuthNetwork::Public, "https://pds.example").unwrap();
    for value in ["", "bad\"nonce", "bad\\nonce", "bad nonce", "bad\nnonce"] {
        let response = OAuthResponse {
            status: 200,
            headers: vec![("DPoP-Nonce".into(), value.as_bytes().to_vec())],
            body: vec![],
            dispatch: OAuthDispatchState::NotStarted,
            server: None,
        };
        let failure = super::protocol::test_nonce(&response).unwrap_err();
        assert_eq!(
            failure.kind,
            OAuthFailureKind::Predicate(OAuthPredicate::Nonce)
        );
        let failure = Nonces::decode(
            OAuthNetwork::Public,
            vec![NonceWire {
                origin: origin.as_url().to_string(),
                namespace: DpopNonceNamespace::Authorization,
                value: value.into(),
            }],
            &origin,
            None,
        )
        .err()
        .unwrap();
        assert_eq!(
            failure.kind,
            OAuthFailureKind::Predicate(OAuthPredicate::Nonce)
        );
        assert!(!format!("{failure:?} {failure}").contains("bad"));
    }
    let valid = "!#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~";
    assert_eq!(DpopNonce::parse(valid.into()).unwrap().text(), valid);
}
#[test]
fn oauth_public_metadata_failure_retains_closed_conditions_and_safe_provenance() {
    for (field, value, expected) in [
        (
            "issuer",
            json!("https://auth.example/secret-marker-issuer"),
            OAuthMetadataCondition::Issuer,
        ),
        (
            "scopes_supported",
            json!(["secret-marker-scope"]),
            OAuthMetadataCondition::ScopesSupported,
        ),
        (
            "dpop_signing_alg_values_supported",
            json!(["secret-marker-algorithm"]),
            OAuthMetadataCondition::DpopSigningAlgorithms,
        ),
        (
            "token_endpoint",
            json!("http://tokens.example/secret-marker-endpoint?secret-marker-query=1"),
            OAuthMetadataCondition::TokenEndpoint,
        ),
    ] {
        let mut document = metadata();
        document[field] = value;
        let server = Server::new(move |_| Reply::json(200, document.clone()));
        let mut fixture = Fixture::new(metadata(), token(), false, false);
        fixture
            .http
            .routes
            .insert("auth.example".into(), server.address);
        let failure = oauth_begin(
            &mut fixture.http,
            &mut Store::default(),
            subject("https://pds.example"),
            client(),
            OAuthExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(failure.cause.metadata_condition, Some(expected));
        assert_eq!(failure.operation, OAuthOperation::Begin);
        assert_eq!(failure.stage, OAuthStage::AuthorizationMetadata);
        assert_eq!(failure.server.as_deref(), Some("https://auth.example"));
        assert!(matches!(
            failure.dispatch,
            OAuthDispatchState::ResponseObserved { status: 200, .. }
        ));
        let rendered = format!(
            "{failure:?} {failure} {:?}",
            std::error::Error::source(&failure)
        );
        assert!(!rendered.contains("secret-marker"));
        assert!(server
            .observed()
            .iter()
            .all(|request| request.method == "GET"));
    }
    let server = Server::new(|_| {
        Reply::json(
            200,
            json!({"resource":"https://wrong.example/secret-marker","authorization_servers":["https://auth.example"]}),
        )
    });
    let mut fixture = Fixture::new(metadata(), token(), false, false);
    fixture
        .http
        .routes
        .insert("pds.example".into(), server.address);
    let failure = oauth_begin(
        &mut fixture.http,
        &mut Store::default(),
        subject("https://pds.example"),
        client(),
        OAuthExecutionControl::default(),
    )
    .unwrap_err();
    assert_eq!(
        failure.cause.metadata_condition,
        Some(OAuthMetadataCondition::Resource)
    );
    assert_eq!(failure.stage, OAuthStage::ResourceMetadata);
}
#[test]
fn oauth_tls_fixture_rejects_invalid_verifier_against_par_challenge() {
    let mut fixture = Fixture::new(metadata(), token(), false, false);
    let mut store = Store::default();
    let authorization = fixture.begin(&mut store);
    let mut pending: Value =
        serde_json::from_slice(store.pending[authorization.pending.store_key()].as_bytes())
            .unwrap();
    pending["verifier"] = json!("A".repeat(64));
    store.pending.insert(
        authorization.pending.store_key().clone(),
        OAuthStoredBytes::from_bytes(serde_json::to_vec(&pending).unwrap()).unwrap(),
    );
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("state", pending["state"].as_str().unwrap())
        .append_pair("iss", pending["issuer"].as_str().unwrap())
        .append_pair("code", "code-secret-marker")
        .finish();
    let failure = oauth_complete(
        &mut fixture.http,
        &mut store,
        &authorization.pending,
        &query,
        OAuthExecutionControl::default(),
    )
    .unwrap_err();
    assert_eq!(
        failure.kind,
        OAuthFailureKind::Predicate(OAuthPredicate::Status)
    );
    assert!(matches!(
        failure.dispatch,
        OAuthDispatchState::ResponseObserved { status: 400, .. }
    ));
    assert!(store.active_session().is_none());
    assert_eq!(
        fixture
            .auth
            .observed()
            .iter()
            .filter(|request| request.target.starts_with("/oauth/exchange"))
            .count(),
        1
    );
}
#[test]
fn oauth_tls_public_operations_complete_success_and_abandon_pending() {
    let mut fixture = Fixture::new(metadata(), token(), false, true);
    let mut store = Store::default();
    let authorization = fixture.begin(&mut store);
    let session = fixture.complete(&mut store, &authorization);
    assert_eq!(session.credential().auth_scheme(), "DPoP");
    let response = oauth_resource(
        &mut fixture.http,
        &mut store,
        OAuthResourceRequest::new(
            OAuthNetwork::Public,
            "GET",
            crate::http_url::HttpUrl::parse("https://pds.example/xrpc/test?aud=example").unwrap(),
            vec![],
            vec![],
        )
        .unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    assert_eq!(response.status, 200);
    let refreshed = oauth_refresh(
        &mut fixture.http,
        &mut store,
        OAuthExecutionControl::default(),
    )
    .unwrap()
    .accepted()
    .unwrap();
    assert!(matches!(
        refreshed.refresh_state(),
        RefreshState::Available(_)
    ));
    let next = fixture.begin(&mut store);
    assert_eq!(
        oauth_abandon(&mut store, &next.pending).unwrap(),
        OAuthAbandonment::Abandoned
    );
    assert!(!store.pending.contains_key(next.pending.store_key()));
    for request in fixture
        .auth
        .observed()
        .into_iter()
        .chain(fixture.resource.observed())
    {
        assert_eq!(request.headers["host"], request.tls_server_name);
        if request.headers.contains_key("dpop") {
            claims(&request);
        }
    }
}

#[test]
fn oauth_linkage_common_client_get_post_private_tls_preserves_store_and_evidence() {
    use crate::{
        Client, ExecutionContext, ExecutionEvidence, InputBody, OperationInput, OperationSelection,
        RouteRole, RouteSelection,
    };
    let mut fixture = Fixture::new(metadata(), token(), false, false);
    let mut store = Store::default();
    let authorization = fixture.begin(&mut store);
    fixture.complete(&mut store, &authorization);
    let resource = Server::new(|request| {
        if request.method == "GET" {
            Reply::json(200, json!({"preferences":[],"future":null}))
        } else {
            Reply {
                status: 200,
                headers: vec![("DPoP-Nonce".into(), "sdk-resource-nonce".into())],
                body: vec![],
            }
        }
    });
    fixture
        .http
        .routes
        .insert("pds.example".into(), resource.address);
    let client = Client::new().unwrap();
    let saves_before = store.saves.len();
    let nonces_before = store.nonce_writes;
    let rev_before = store.read_active().unwrap().revision;
    {
        let mut context = ExecutionContext::oauth(
            RouteSelection::new("https://pds.example", RouteRole::PdsAccountGateway).unwrap(),
            &mut fixture.http,
            &mut store,
            OAuthExecutionControl::default(),
        )
        .unwrap();
        let get = client
            .execute(
                OperationSelection::Lexicon("app.bsky.actor.getPreferences"),
                OperationInput {
                    parameters: necoherence::exact_json::JsonValue::Obj(vec![]),
                    body: InputBody::Empty,
                },
                &mut context,
            )
            .unwrap();
        assert!(matches!(get.execution, ExecutionEvidence::OAuth(_)));
        assert_eq!(get.http.status(), 200);
        let post = client
            .execute(
                OperationSelection::Lexicon("app.bsky.actor.putPreferences"),
                OperationInput {
                    parameters: necoherence::exact_json::JsonValue::Obj(vec![]),
                    body: InputBody::Json(
                        necoherence::exact_json::parse_json_text("{\"preferences\":[]}").unwrap(),
                    ),
                },
                &mut context,
            )
            .unwrap();
        assert!(matches!(post.output, crate::OperationOutput::Empty));
        let ExecutionEvidence::OAuth(response) = post.execution else {
            panic!()
        };
        assert_eq!(response.body, post.http.body());
        assert_eq!(response.headers, post.http.headers());
    }
    assert_eq!(store.saves.len(), saves_before);
    assert_eq!(store.read_active().unwrap().revision, rev_before);
    assert_eq!(store.nonce_writes, nonces_before + 2);
    let requests = resource.observed();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].method, "GET");
    assert_eq!(requests[1].method, "POST");
    for request in &requests {
        assert_eq!(
            request.headers["authorization"],
            "DPoP access-secret-marker"
        );
        assert_eq!(request.tls_server_name, "pds.example");
        assert_eq!(claims(request).1["htm"], request.method);
    }
    assert_eq!(requests[1].body, b"{\"preferences\":[]}");
    assert!(store.active_session().is_some());
    assert_eq!(
        store.nonce_text("https://pds.example", DpopNonceNamespace::Resource),
        Some("sdk-resource-nonce")
    );
}

#[test]
fn oauth_linkage_common_client_store_failure_retains_owned_safe_cause() {
    use crate::{
        Client, ExecutionContext, InputBody, OperationInput, OperationSelection, RouteRole,
        RouteSelection, SdkCause,
    };
    let mut fixture = Fixture::new(metadata(), token(), false, false);
    let mut store = Store::default();
    let authorization = fixture.begin(&mut store);
    fixture.complete(&mut store, &authorization);
    let resource = Server::new(|_| Reply::json(200, json!({"preferences":[]})));
    fixture
        .http
        .routes
        .insert("pds.example".into(), resource.address);
    store.fail_active = true;
    let client = Client::new().unwrap();
    let mut context = ExecutionContext::oauth(
        RouteSelection::new("https://pds.example", RouteRole::PdsAccountGateway).unwrap(),
        &mut fixture.http,
        &mut store,
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let Err(failure) = client.execute(
        OperationSelection::Lexicon("app.bsky.actor.getPreferences"),
        OperationInput {
            parameters: necoherence::exact_json::JsonValue::Obj(vec![]),
            body: InputBody::Empty,
        },
        &mut context,
    ) else {
        panic!()
    };
    assert!(
        matches!(failure.cause(), SdkCause::OAuth(cause) if cause.kind == OAuthFailureKind::Store && matches!(cause.dispatch, OAuthDispatchState::ResponseObserved { .. }))
    );
    let Some(crate::ExecutionEvidence::OAuth(response)) = failure.observation() else {
        panic!()
    };
    assert_eq!(response.status, 200);
    assert_eq!(response.body, b"{\"preferences\":[]}");
    assert!(response
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("DPoP-Nonce")));
    assert!(!format!(
        "{failure:?} {failure} {:?}",
        std::error::Error::source(&failure)
    )
    .contains("access-secret-marker"));
    assert_eq!(resource.observed().len(), 1);
}

#[test]
fn oauth_linkage_service_acquisition_uses_actual_single_active_binding() {
    use crate::{Client, ExecutionContext, RouteRole, RouteSelection};
    struct CountingStore {
        inner: Store,
        active_loads: usize,
    }
    impl OAuthSessionStore for CountingStore {
        fn load(
            &mut self,
            key: &PendingKey,
        ) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
            self.inner.load(key)
        }
        fn save(
            &mut self,
            key: &PendingKey,
            bytes: &OAuthStoredBytes,
        ) -> Result<(), OAuthStoreFailure> {
            self.inner.save(key, bytes)
        }
        fn remove(&mut self, key: &PendingKey) -> Result<(), OAuthStoreFailure> {
            self.inner.remove(key)
        }
        fn read_active(&mut self) -> Result<Versioned<Occupant>, OAuthStoreFailure> {
            self.active_loads += 1;
            self.inner.read_active()
        }
        fn replace_active(
            &mut self,
            expected: SessionRevision,
            next: Occupant,
        ) -> Result<SessionRevision, OAuthStoreFailure> {
            self.inner.replace_active(expected, next)
        }
        fn clear_active(
            &mut self,
            expected: SessionRevision,
        ) -> Result<SessionRevision, OAuthStoreFailure> {
            self.inner.clear_active(expected)
        }
        fn lock_refresh(&mut self, wait: Duration) -> Result<RefreshLockGuard, OAuthStoreFailure> {
            self.inner.lock_refresh(wait)
        }
        fn read_nonce(&mut self, key: &NonceKey) -> Result<Option<DpopNonce>, OAuthStoreFailure> {
            self.inner.read_nonce(key)
        }
        fn write_nonce(
            &mut self,
            key: &NonceKey,
            nonce: &DpopNonce,
        ) -> Result<(), OAuthStoreFailure> {
            self.inner.write_nonce(key, nonce)
        }
    }
    let mut fixture = Fixture::new(metadata(), token(), false, false);
    let mut initial = Store::default();
    let authorization = fixture.begin(&mut initial);
    let session = fixture.complete(&mut initial, &authorization);
    let mut store = CountingStore {
        inner: initial,
        active_loads: 0,
    };
    let resource = Server::new(|_| Reply::json(200, json!({"token":"service-secret"})));
    fixture
        .http
        .routes
        .insert("pds.example".into(), resource.address);
    let client = Client::new().unwrap();
    let mut context = ExecutionContext::oauth(
        RouteSelection::new("https://pds.example", RouteRole::PdsAccount).unwrap(),
        &mut fixture.http,
        &mut store,
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let credential = client
        .acquire_bluesky_video_upload(&mut context, 100)
        .unwrap();
    assert_eq!(credential.issuer_account(), session.binding().did());
    assert_eq!(
        credential.issuer_resource().as_url().as_str(),
        session.binding().resource().as_str()
    );
    assert_eq!(credential.audience().as_str(), "did:web:pds.example");
    assert_eq!(credential.expires_at(), 1900);
    drop(context);
    assert_eq!(store.active_loads, 1);
    let requests = resource.observed();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].headers["authorization"],
        "DPoP access-secret-marker"
    );
    assert!(requests[0].target.contains("aud=did%3Aweb%3Apds.example"));
}

#[derive(Default)]
struct ScopeStore {
    inner: Store,
    active_loads: usize,
}
impl OAuthSessionStore for ScopeStore {
    fn load(&mut self, key: &PendingKey) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
        self.inner.load(key)
    }
    fn save(
        &mut self,
        key: &PendingKey,
        bytes: &OAuthStoredBytes,
    ) -> Result<(), OAuthStoreFailure> {
        self.inner.save(key, bytes)
    }
    fn remove(&mut self, key: &PendingKey) -> Result<(), OAuthStoreFailure> {
        self.inner.remove(key)
    }
    fn read_active(&mut self) -> Result<Versioned<Occupant>, OAuthStoreFailure> {
        self.active_loads += 1;
        self.inner.read_active()
    }
    fn replace_active(
        &mut self,
        expected: SessionRevision,
        next: Occupant,
    ) -> Result<SessionRevision, OAuthStoreFailure> {
        self.inner.replace_active(expected, next)
    }
    fn clear_active(
        &mut self,
        expected: SessionRevision,
    ) -> Result<SessionRevision, OAuthStoreFailure> {
        self.inner.clear_active(expected)
    }
    fn lock_refresh(&mut self, wait: Duration) -> Result<RefreshLockGuard, OAuthStoreFailure> {
        self.inner.lock_refresh(wait)
    }
    fn read_nonce(&mut self, key: &NonceKey) -> Result<Option<DpopNonce>, OAuthStoreFailure> {
        self.inner.read_nonce(key)
    }
    fn write_nonce(&mut self, key: &NonceKey, nonce: &DpopNonce) -> Result<(), OAuthStoreFailure> {
        self.inner.write_nonce(key, nonce)
    }
}

#[test]
fn oauth_linkage_scope_clock_failure_precedes_active_load_in_sdk_and_public_api() {
    use crate::{
        Client, ExecutionContext, InputBody, OperationInput, OperationSelection, RouteRole,
        RouteSelection, SdkCause,
    };
    let client = Client::new().unwrap();
    for public_api in [false, true] {
        let mut http = fixture_http();
        http.runtime.finite = Some(runtime::Finite {
            monotonic: vec![].into(),
            utc: vec![].into(),
            entropy: vec![].into(),
            identities: vec![].into(),
        });
        let mut store = ScopeStore::default();
        let failure = if public_api {
            oauth_resource(
                &mut http,
                &mut store,
                OAuthResourceRequest::new(
                    OAuthNetwork::Public,
                    "GET",
                    crate::http_url::HttpUrl::parse(
                        "https://pds.example/xrpc/app.bsky.actor.getPreferences",
                    )
                    .unwrap(),
                    vec![],
                    vec![],
                )
                .unwrap(),
                OAuthExecutionControl::default(),
            )
            .unwrap_err()
        } else {
            let mut context = ExecutionContext::oauth(
                RouteSelection::new("https://pds.example", RouteRole::PdsAccountGateway).unwrap(),
                &mut http,
                &mut store,
                OAuthExecutionControl::default(),
            )
            .unwrap();
            let Err(failure) = client.execute(
                OperationSelection::Lexicon("app.bsky.actor.getPreferences"),
                OperationInput {
                    parameters: necoherence::exact_json::JsonValue::Obj(vec![]),
                    body: InputBody::Empty,
                },
                &mut context,
            ) else {
                panic!()
            };
            let SdkCause::OAuth(cause) = failure.cause() else {
                panic!()
            };
            cause.clone()
        };
        assert_eq!(failure.kind, OAuthFailureKind::Clock);
        assert_eq!(failure.stage, OAuthStage::Runtime);
        assert_eq!(failure.dispatch, OAuthDispatchState::NotStarted);
        assert_eq!(store.active_loads, 0);
    }
}

#[test]
fn oauth_linkage_scope_deadline_after_load_is_consumed_once_with_zero_http() {
    use crate::{
        Client, ExecutionContext, InputBody, OperationInput, OperationSelection, RouteRole,
        RouteSelection, SdkCause,
    };
    let client = Client::new().unwrap();
    for public_api in [false, true] {
        let mut fixture = Fixture::new(metadata(), token(), false, false);
        let mut initial = Store::default();
        let authorization = fixture.begin(&mut initial);
        fixture.complete(&mut initial, &authorization);
        let mut store = ScopeStore {
            inner: initial,
            active_loads: 0,
        };
        let resource = Server::new(|_| Reply::json(200, json!({"preferences":[]})));
        fixture
            .http
            .routes
            .insert("pds.example".into(), resource.address);
        fixture.http.runtime.finite = Some(runtime::Finite {
            monotonic: vec![
                Duration::ZERO,
                Duration::from_millis(101),
                Duration::from_millis(102),
                Duration::from_millis(103),
            ]
            .into(),
            utc: vec![100].into(),
            entropy: vec![vec![3; 24]].into(),
            identities: vec![[1; 24]].into(),
        });
        let control = OAuthExecutionControl {
            timeout: Duration::from_millis(100),
            ..Default::default()
        };
        let failure = if public_api {
            oauth_resource(
                &mut fixture.http,
                &mut store,
                OAuthResourceRequest::new(
                    OAuthNetwork::Public,
                    "GET",
                    crate::http_url::HttpUrl::parse(
                        "https://pds.example/xrpc/app.bsky.actor.getPreferences",
                    )
                    .unwrap(),
                    vec![],
                    vec![],
                )
                .unwrap(),
                control,
            )
            .unwrap_err()
        } else {
            let mut context = ExecutionContext::oauth(
                RouteSelection::new("https://pds.example", RouteRole::PdsAccountGateway).unwrap(),
                &mut fixture.http,
                &mut store,
                control,
            )
            .unwrap();
            let Err(failure) = client.execute(
                OperationSelection::Lexicon("app.bsky.actor.getPreferences"),
                OperationInput {
                    parameters: necoherence::exact_json::JsonValue::Obj(vec![]),
                    body: InputBody::Empty,
                },
                &mut context,
            ) else {
                panic!()
            };
            let SdkCause::OAuth(cause) = failure.cause() else {
                panic!()
            };
            cause.clone()
        };
        assert_eq!(failure.kind, OAuthFailureKind::Deadline);
        assert!(matches!(
            failure.dispatch,
            OAuthDispatchState::BeforeDispatch { .. }
        ));
        assert_eq!(store.active_loads, 1);
        assert_eq!(resource.observed().len(), 0);
        assert_eq!(
            fixture
                .http
                .runtime
                .finite
                .as_ref()
                .unwrap()
                .monotonic
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![Duration::from_millis(102), Duration::from_millis(103)]
        );
    }
}

#[test]
fn oauth_saved_pending_and_session_require_the_original_network() {
    for network in [OAuthNetwork::Public, OAuthNetwork::Development] {
        let mut fixture = Fixture::new(metadata(), token(), false, false);
        fixture.http.network = network;
        let mut store = Store::default();
        let authorization = fixture.begin(&mut store);
        let original = store.pending[authorization.pending.store_key()].clone();
        fixture.http.network = match network {
            OAuthNetwork::Public => OAuthNetwork::Development,
            OAuthNetwork::Development => OAuthNetwork::Public,
        };
        let failure = oauth_complete(
            &mut fixture.http,
            &mut store,
            &authorization.pending,
            "",
            OAuthExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(failure.stage, OAuthStage::Pending);
        assert_eq!(
            failure.kind,
            OAuthFailureKind::Predicate(OAuthPredicate::Schema)
        );
        assert_eq!(
            store.pending[authorization.pending.store_key()].as_bytes(),
            original.as_bytes()
        );
        fixture.http.network = network;
        let session = fixture.complete(&mut store, &authorization);
        let bytes = session.encode().unwrap();
        assert_eq!(
            StoredSession::decode(network, &bytes)
                .unwrap()
                .encode()
                .unwrap()
                .as_bytes(),
            bytes.as_bytes()
        );
        let other = match network {
            OAuthNetwork::Public => OAuthNetwork::Development,
            OAuthNetwork::Development => OAuthNetwork::Public,
        };
        assert_eq!(
            StoredSession::decode(other, &bytes).unwrap_err().kind(),
            OAuthFailureKind::Decode
        );
    }
}

#[test]
fn oauth_development_hosted_client_restores_with_its_network() {
    let client = OAuthClient::hosted(
        OAuthNetwork::Development,
        crate::http_url::HttpUrl::parse("http://localhost/metadata.json").unwrap(),
        crate::http_url::HttpUrl::parse("http://127.0.0.1/callback").unwrap(),
        vec!["atproto".into()],
    )
    .unwrap();
    let restored = OAuthClient::restore(
        OAuthNetwork::Development,
        client.id().as_str(),
        client.redirect().as_str(),
        vec!["atproto".into()],
    )
    .unwrap();
    assert_eq!(restored.id(), client.id());
    assert_eq!(restored.redirect(), client.redirect());
    assert!(OAuthClient::restore(
        OAuthNetwork::Public,
        client.id().as_str(),
        client.redirect().as_str(),
        vec!["atproto".into()]
    )
    .is_err());
}

#[test]
fn oauth_hosted_network_mismatch_precedes_http_and_pending_save() {
    for (client_network, http_network) in [
        (OAuthNetwork::Development, OAuthNetwork::Public),
        (OAuthNetwork::Public, OAuthNetwork::Development),
    ] {
        let mut fixture = Fixture::new(metadata(), token(), false, false);
        fixture.http.network = http_network;
        let mut store = Store::default();
        let client = OAuthClient::hosted(
            client_network,
            crate::http_url::HttpUrl::parse("https://client.example/metadata.json").unwrap(),
            crate::http_url::HttpUrl::parse("https://client.example/callback").unwrap(),
            vec!["atproto".into()],
        )
        .unwrap();
        let failure = oauth_begin(
            &mut fixture.http,
            &mut store,
            subject("https://pds.example"),
            client,
            OAuthExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(failure.operation, OAuthOperation::Begin);
        assert_eq!(failure.stage, OAuthStage::Input);
        assert_eq!(
            failure.kind,
            OAuthFailureKind::Predicate(OAuthPredicate::Client)
        );
        assert_eq!(failure.dispatch, OAuthDispatchState::NotStarted);
        assert!(store.pending.is_empty());
        assert!(store.active_session().is_none());
        assert!(store.saves.is_empty());
        assert!(fixture.auth.observed().is_empty());
        assert!(fixture.resource.observed().is_empty());
    }
}

#[test]
fn oauth_error_code_preserves_exact_allowed_bytes_and_length() {
    for byte in 0u8..=127 {
        let value = char::from(byte).to_string();
        let allowed = (0x20..=0x21).contains(&byte)
            || (0x23..=0x5b).contains(&byte)
            || (0x5d..=0x7e).contains(&byte);
        assert_eq!(OAuthErrorCode::parse(value.clone()).is_some(), allowed);
        if allowed {
            assert_eq!(
                OAuthErrorCode::parse(value.clone()).unwrap().as_str(),
                value
            );
        }
    }
    assert!(OAuthErrorCode::parse(String::new()).is_none());
    assert!(OAuthErrorCode::parse("拒否".into()).is_none());
    assert_eq!(
        OAuthErrorCode::parse("a".repeat(64))
            .unwrap()
            .as_str()
            .len(),
        64
    );
    assert!(OAuthErrorCode::parse("a".repeat(65)).is_none());
}

#[test]
fn oauth_callback_failure_preserves_only_valid_error_codes() {
    let mut f = Fixture::new(metadata(), token(), false, false);
    let mut store = Store::default();
    let authorization = f.begin(&mut store);
    let pending: Value =
        serde_json::from_slice(store.pending[authorization.pending.store_key()].as_bytes())
            .unwrap();
    for error in [
        "access_denied".to_owned(),
        "a".repeat(64),
        "a".repeat(65),
        "\"".into(),
        "\\".into(),
        "\n".into(),
        "拒否".into(),
    ] {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("state", pending["state"].as_str().unwrap())
            .append_pair("iss", pending["issuer"].as_str().unwrap())
            .append_pair("error", &error)
            .finish();
        let failure = oauth_complete(
            &mut f.http,
            &mut store,
            &authorization.pending,
            &query,
            OAuthExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(failure.server_error, OAuthErrorCode::parse(error.clone()));
        if error == "access_denied" {
            assert_eq!(
                failure.to_string(),
                "OAuth Complete Callback: Predicate(Callback), error access_denied"
            );
        }
    }
}

#[test]
fn oauth_token_failure_preserves_error_with_and_without_nonce() {
    for with_nonce in [false, true] {
        let mut f = Fixture::new(metadata(), token(), false, false);
        let mut store = Store::default();
        let authorization = f.begin(&mut store);
        let server = Server::new(move |_| {
            let mut reply = Reply::json(400, json!({"error":"invalid_grant"}));
            if !with_nonce {
                reply
                    .headers
                    .retain(|(name, _)| !name.eq_ignore_ascii_case("dpop-nonce"));
            }
            reply
        });
        f.http
            .routes
            .insert("tokens.example".into(), server.address);
        let pending: Value =
            serde_json::from_slice(store.pending[authorization.pending.store_key()].as_bytes())
                .unwrap();
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("state", pending["state"].as_str().unwrap())
            .append_pair("iss", pending["issuer"].as_str().unwrap())
            .append_pair("code", "code-secret-marker")
            .finish();
        let failure = oauth_complete(
            &mut f.http,
            &mut store,
            &authorization.pending,
            &query,
            OAuthExecutionControl::default(),
        )
        .unwrap_err();
        assert_eq!(
            failure.server_error.as_ref().unwrap().as_str(),
            "invalid_grant"
        );
        assert_eq!(
            failure.kind,
            OAuthFailureKind::Predicate(OAuthPredicate::Status)
        );
        assert!(failure
            .to_string()
            .ends_with(", server https://tokens.example, HTTP 400, error invalid_grant"));
    }
}

#[test]
fn oauth_observed_failure_displays_origin_status_and_valid_json_error() {
    let mut response = OAuthResponse {
        status: 400,
        headers: vec![(
            "content-type".into(),
            b"application/json; charset=utf-8".to_vec(),
        )],
        body: br#"{"error":"invalid_request","error_description":"secret-marker"}"#.to_vec(),
        dispatch: OAuthDispatchState::ResponseObserved {
            id: OAuthDispatchId("dispatch-marker".into()),
            status: 400,
        },
        server: Some("https://auth.example".into()),
    };
    let failure = response
        .json(OAuthOperation::Begin, OAuthStage::Par, 201)
        .unwrap_err();
    assert_eq!(failure.to_string(),
        "OAuth Begin Par: Predicate(Status), server https://auth.example, HTTP 400, error invalid_request");
    for value in [
        json!({"error":"a".repeat(65)}),
        json!({"error":"bad\nvalue"}),
        json!({"error":42}),
        json!({}),
    ] {
        response.body = serde_json::to_vec(&value).unwrap();
        assert!(response
            .json(OAuthOperation::Begin, OAuthStage::Par, 201)
            .unwrap_err()
            .server_error
            .is_none());
    }
    response.body = br#"{"error":"invalid_request"}"#.to_vec();
    response.headers[0].1 = b"text/plain".to_vec();
    assert!(response.server_error().is_none());
    response.headers[0].1 = b"application/json".to_vec();
    response.status = 399;
    assert!(response.server_error().is_none());
    response.status = 500;
    response.dispatch = OAuthDispatchState::ResponseObserved {
        id: OAuthDispatchId("dispatch-marker".into()),
        status: 500,
    };
    response.body = b"{}".to_vec();
    assert_eq!(
        response
            .json(OAuthOperation::Begin, OAuthStage::Par, 201)
            .unwrap_err()
            .to_string(),
        "OAuth Begin Par: Predicate(Status), server https://auth.example, HTTP 500"
    );
}

#[test]
fn oauth_failure_source_chains_through_safe_oauth_cause_to_hash_error() {
    use std::error::Error;
    let root = neco_sha2::Sha256Error::MessageTooLong {
        processed: 0,
        appended: 1,
        maximum: 0,
    };
    let mut failure = OAuthFailure::new(
        OAuthOperation::Begin,
        OAuthStage::Crypto,
        OAuthFailureKind::Crypto,
    );
    failure.cause.hash = Some(root);
    let hop1 = failure.source().expect("SafeOAuthCause source");
    assert!(hop1.downcast_ref::<SafeOAuthCause>().is_some());
    let hop2 = hop1.source().expect("Sha256Error source");
    assert_eq!(hop2.downcast_ref::<neco_sha2::Sha256Error>(), Some(&root));
}

#[test]
fn resource_writes_only_nonce() {
    let mut f = Fixture::new(metadata(), token(), false, false);
    let mut s = Store::default();
    let a = f.begin(&mut s);
    let initial = f.complete(&mut s, &a);
    let rev_before = s.read_active().unwrap().revision;
    let saves_before = s.saves.len();
    oauth_resource(
        &mut f.http,
        &mut s,
        OAuthResourceRequest::new(
            OAuthNetwork::Public,
            "GET",
            crate::http_url::HttpUrl::parse("https://pds.example/xrpc/test").unwrap(),
            vec![],
            vec![],
        )
        .unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    assert_eq!(s.read_active().unwrap().revision, rev_before);
    assert_eq!(s.saves.len(), saves_before);
    assert_eq!(
        s.active_session().unwrap().access_jwt(),
        initial.access_jwt()
    );
    assert_eq!(
        s.nonce_text("https://pds.example", DpopNonceNamespace::Resource),
        Some("resource-nonce")
    );
}

#[test]
fn nonce_put_failure_preserves_session() {
    let mut f = Fixture::new(metadata(), token(), false, false);
    let mut s = Store::default();
    let a = f.begin(&mut s);
    f.complete(&mut s, &a);
    let mut refreshed_tok = token();
    refreshed_tok["access_token"] = json!("new-access-secret");
    refreshed_tok["refresh_token"] = json!("new-refresh-secret");
    let server = Server::new(move |r| {
        if r.method == "GET" {
            Reply::json(200, metadata())
        } else {
            let mut reply = Reply::json(200, refreshed_tok.clone());
            reply.headers[1].1 = "next-auth-nonce".into();
            reply
        }
    });
    f.http.routes.insert("auth.example".into(), server.address);
    f.http
        .routes
        .insert("tokens.example".into(), server.address);
    s.fail_nonce_write = true;
    let err = oauth_refresh(&mut f.http, &mut s, OAuthExecutionControl::default()).unwrap_err();
    assert_eq!(err.kind, OAuthFailureKind::Store);
    assert_eq!(
        s.active_session().unwrap().access_jwt(),
        "new-access-secret"
    );
    assert!(matches!(
        s.active_session().unwrap().refresh_state(),
        RefreshState::Available(secret) if secret.text() == "new-refresh-secret"
    ));
}

#[test]
fn oauth_store_superseded() {
    let mut f = Fixture::new(metadata(), token(), false, false);
    let mut s = Store::default();
    let a = f.begin(&mut s);
    let initial = f.complete(&mut s, &a);
    let mut replacement = initial.clone();
    if let crate::credentials::SessionCredential::OAuthDpop(ref mut d) = replacement.credential {
        d.access = super::values::Secret::parse("other-writer-access".into()).unwrap();
    }
    s.supersede_once = Some(replacement);
    let err = oauth_refresh(&mut f.http, &mut s, OAuthExecutionControl::default()).unwrap_err();
    assert_eq!(err.kind, OAuthFailureKind::Superseded);
    assert!(err.cause.expected.is_some());
    assert!(err.cause.found.is_some());
    assert_ne!(err.cause.expected, err.cause.found);
    assert_eq!(
        s.active_session().unwrap().access_jwt(),
        "other-writer-access"
    );
}

#[test]
fn closed_oauth_superseded() {
    let err = OAuthFailure::store(
        OAuthOperation::Refresh,
        OAuthStage::Active,
        OAuthStoreFailure::superseded(SessionRevision::new(1, 2), SessionRevision::new(1, 3)),
    );
    assert_eq!(err.kind, OAuthFailureKind::Superseded);
    assert_eq!(
        super::slot::TransitionFailureKind::SessionSuperseded.as_str(),
        "session_superseded"
    );
}

#[test]
fn nonce_last_write_wins() {
    let mut store = Store::default();
    let key =
        NonceKey::from_origin_str("https://pds.example", DpopNonceNamespace::Resource).unwrap();
    let n1 = DpopNonce::parse("nonce-first".into()).unwrap();
    let n2 = DpopNonce::parse("nonce-second".into()).unwrap();
    StoreNonces::new(&mut store).put(&key, &n1).unwrap();
    StoreNonces::new(&mut store).put(&key, &n2).unwrap();
    assert_eq!(
        StoreNonces::new(&mut store)
            .get(&key)
            .unwrap()
            .as_ref()
            .map(DpopNonce::text),
        Some("nonce-second")
    );
}
