use super::{
    http::{OAuthResponse, Request},
    metadata::{AuthorizationAuthority, ResourceMetadata, ServerOrigin},
    runtime::Scope,
    values::{
        endpoint, DpopNonce, DpopNonceNamespace, NonceWire, Nonces, PrivateKey, Scopes, Secret,
        State, Verifier,
    },
    *,
};
use crate::credentials::{
    OAuthDpopCredential, RefreshState, SessionCredential, StoredSession, StoredSessionBinding,
};
use neco_atproto_core::Did;
use neco_atproto_identity::IdentityInfo;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use url::Url;

#[derive(Clone)]
pub struct OAuthClient {
    id: Url,
    redirect: Url,
    scopes: Scopes,
    hosted_network: Option<OAuthNetwork>,
}
impl OAuthClient {
    pub fn loopback(
        callback: Url,
        scopes: impl IntoIterator<Item = String>,
    ) -> Result<Self, OAuthFailure> {
        let scopes = Scopes::parse(scopes)?;
        if callback.scheme() != "http"
            || !callback.host().is_some_and(|h| {
                matches!(h,url::Host::Ipv4(ip) if ip.is_loopback())
                    || matches!(h,url::Host::Ipv6(ip) if ip.is_loopback())
            })
            || !callback.username().is_empty()
            || callback.password().is_some()
            || callback.fragment().is_some()
        {
            return Err(fail(
                OAuthOperation::Begin,
                OAuthStage::Input,
                OAuthPredicate::Client,
            ));
        }
        let mut id = Url::parse("http://localhost/").map_err(|_| {
            fail(
                OAuthOperation::Begin,
                OAuthStage::Input,
                OAuthPredicate::Client,
            )
        })?;
        id.query_pairs_mut()
            .append_pair("redirect_uri", callback.as_str())
            .append_pair("scope", &scopes.text());
        Ok(Self {
            id,
            redirect: callback,
            scopes,
            hosted_network: None,
        })
    }
    pub fn hosted(
        network: OAuthNetwork,
        id: Url,
        redirect: Url,
        scopes: impl IntoIterator<Item = String>,
    ) -> Result<Self, OAuthFailure> {
        endpoint(network, id.as_str())?;
        endpoint(network, redirect.as_str())?;
        if id.fragment().is_some() || id.port().is_some() || redirect.fragment().is_some() {
            return Err(fail(
                OAuthOperation::Begin,
                OAuthStage::Input,
                OAuthPredicate::Client,
            ));
        }
        Ok(Self {
            id,
            redirect,
            scopes: Scopes::parse(scopes)?,
            hosted_network: Some(network),
        })
    }
    pub(crate) fn restore(
        network: OAuthNetwork,
        id: &str,
        redirect: &str,
        scopes: Vec<String>,
    ) -> Result<Self, OAuthFailure> {
        let id = Url::parse(id).map_err(|_| {
            fail(
                OAuthOperation::Decode,
                OAuthStage::Input,
                OAuthPredicate::Client,
            )
        })?;
        let redirect = Url::parse(redirect).map_err(|_| {
            fail(
                OAuthOperation::Decode,
                OAuthStage::Input,
                OAuthPredicate::Client,
            )
        })?;
        if id.scheme() == "http"
            && id.host_str() == Some("localhost")
            && id.path() == "/"
            && id.query_pairs().any(|(name, _)| name == "redirect_uri")
        {
            let client = Self::loopback(redirect, scopes)?;
            if id != client.id {
                return Err(fail(
                    OAuthOperation::Decode,
                    OAuthStage::Input,
                    OAuthPredicate::Client,
                ));
            }
            Ok(client)
        } else {
            Self::hosted(network, id, redirect, scopes)
        }
    }
    pub(crate) fn id(&self) -> &Url {
        &self.id
    }
    pub(crate) fn redirect(&self) -> &Url {
        &self.redirect
    }
}
impl fmt::Debug for OAuthClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OAuthClient([validated])")
    }
}
#[derive(Clone)]
pub struct OAuthLoginSubject {
    pub identity: IdentityInfo,
    pub login_hint: String,
}
#[derive(Clone, Debug)]
pub struct OAuthPendingHandle {
    key: OAuthStoreKey,
}
impl OAuthPendingHandle {
    pub fn store_key(&self) -> &OAuthStoreKey {
        &self.key
    }
}
pub struct OAuthAuthorization {
    pub pending: OAuthPendingHandle,
    pub authorization_url: Url,
}
impl fmt::Debug for OAuthAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthAuthorization")
            .field("pending", &self.pending)
            .finish_non_exhaustive()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthAbandonment {
    Abandoned,
    AlreadyTerminal,
}
struct ParReceipt {
    request_uri: Secret,
    expires_in: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ParReceiptWire {
    request_uri: String,
    expires_in: u64,
}

impl ParReceipt {
    fn parse(request_uri: String, expires_in: u64) -> Result<Self, OAuthFailure> {
        if Url::parse(&request_uri).is_err() || expires_in == 0 {
            return Err(fail(
                OAuthOperation::Decode,
                OAuthStage::Par,
                OAuthPredicate::RequestUri,
            ));
        }
        Ok(Self {
            request_uri: Secret::parse(request_uri)?,
            expires_in,
        })
    }
}
struct Pending {
    network: OAuthNetwork,
    id: OAuthDispatchId,
    did: Did,
    resource: ServerOrigin,
    issuer: ServerOrigin,
    token: Url,
    par: Url,
    authorization: Url,
    client: OAuthClient,
    login_hint: Secret,
    state: State,
    verifier: Verifier,
    key: PrivateKey,
    nonces: Nonces,
    receipt: Option<ParReceipt>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingWire {
    network: OAuthNetwork,
    schema: u8,
    id: String,
    did: String,
    resource: String,
    issuer: String,
    token: String,
    par: String,
    authorization: String,
    client_id: String,
    redirect: String,
    scopes: Vec<String>,
    login_hint: String,
    state: String,
    verifier: String,
    key: String,
    nonces: Vec<NonceWire>,
    receipt: Option<ParReceiptWire>,
}
impl Pending {
    fn encode(&self) -> Result<OAuthStoredBytes, OAuthFailure> {
        let w = PendingWire {
            network: self.network,
            schema: 1,
            id: self.id.0.clone(),
            did: self.did.as_str().into(),
            resource: self.resource.as_url().to_string(),
            issuer: self.issuer.as_url().to_string(),
            token: self.token.to_string(),
            par: self.par.to_string(),
            authorization: self.authorization.to_string(),
            client_id: self.client.id.to_string(),
            redirect: self.client.redirect.to_string(),
            scopes: self.client.scopes.list(),
            login_hint: self.login_hint.text().into(),
            state: self.state.text().into(),
            verifier: self.verifier.text().into(),
            key: neco_base64::encode_url(self.key.bytes()),
            nonces: self.nonces.wire(),
            receipt: self.receipt.as_ref().map(|r| ParReceiptWire {
                request_uri: r.request_uri.text().into(),
                expires_in: r.expires_in,
            }),
        };
        let b = serde_json::to_vec(&w).map_err(|_| {
            fail(
                OAuthOperation::Decode,
                OAuthStage::Pending,
                OAuthPredicate::Schema,
            )
        })?;
        OAuthStoredBytes::from_bytes(b).map_err(|_| {
            fail(
                OAuthOperation::Decode,
                OAuthStage::Pending,
                OAuthPredicate::Schema,
            )
        })
    }
    fn decode(network: OAuthNetwork, bytes: &OAuthStoredBytes) -> Result<Self, OAuthFailure> {
        let w: PendingWire = serde_json::from_slice(bytes.as_bytes()).map_err(|_| {
            fail(
                OAuthOperation::Decode,
                OAuthStage::Pending,
                OAuthPredicate::Schema,
            )
        })?;
        if w.network != network
            || w.schema != 1
            || !neco_base64::decode_url_strict(&w.id).is_ok_and(|b| b.len() == 24)
        {
            return Err(fail(
                OAuthOperation::Decode,
                OAuthStage::Pending,
                OAuthPredicate::Schema,
            ));
        }
        let issuer = ServerOrigin::parse(network, &w.issuer).map_err(|_| {
            fail(
                OAuthOperation::Decode,
                OAuthStage::Pending,
                OAuthPredicate::Issuer,
            )
        })?;
        Ok(Self {
            network,
            id: OAuthDispatchId(w.id),
            did: Did::new(w.did).map_err(|_| {
                fail(
                    OAuthOperation::Decode,
                    OAuthStage::Pending,
                    OAuthPredicate::Subject,
                )
            })?,
            resource: ServerOrigin::parse(network, &w.resource).map_err(|_| {
                fail(
                    OAuthOperation::Decode,
                    OAuthStage::Pending,
                    OAuthPredicate::Resource,
                )
            })?,
            nonces: Nonces::decode(network, w.nonces, &issuer, None)?,
            receipt: w
                .receipt
                .map(|r| ParReceipt::parse(r.request_uri, r.expires_in))
                .transpose()?,
            issuer,
            token: endpoint(network, &w.token)?,
            par: endpoint(network, &w.par)?,
            authorization: endpoint(network, &w.authorization)?,
            client: OAuthClient::restore(network, &w.client_id, &w.redirect, w.scopes)?,
            login_hint: Secret::parse(w.login_hint)?,
            state: State::parse(w.state)?,
            verifier: Verifier::parse(w.verifier)?,
            key: PrivateKey::parse(neco_base64::decode_url_strict(&w.key).map_err(|_| {
                fail(
                    OAuthOperation::Decode,
                    OAuthStage::Pending,
                    OAuthPredicate::Key,
                )
            })?)?,
        })
    }
}
fn fail(op: OAuthOperation, stage: OAuthStage, p: OAuthPredicate) -> OAuthFailure {
    OAuthFailure::predicate(op, stage, p)
}
fn store_failure(op: OAuthOperation, stage: OAuthStage, f: OAuthStoreFailure) -> OAuthFailure {
    OAuthFailure::store(op, stage, f)
}
fn well_known(origin: &ServerOrigin, name: &str) -> Url {
    let mut u = origin.as_url().clone();
    u.set_path(&format!("/.well-known/{name}"));
    u
}
fn metadata(
    http: &mut OAuthHttpClient,
    scope: &Scope,
    target: Url,
    stage: OAuthStage,
) -> Result<(Value, OAuthResponse), OAuthFailure> {
    let r = http.execute(
        scope,
        stage,
        Request {
            method: Method::GET,
            target,
            headers: vec![("accept".into(), "application/json".into())],
            body: Vec::new(),
        },
    )?;
    Ok((r.json(scope.operation, stage, 200)?, r))
}
fn authority(
    http: &mut OAuthHttpClient,
    scope: &Scope,
    issuer: &ServerOrigin,
) -> Result<AuthorizationAuthority, OAuthFailure> {
    let (v, r) = metadata(
        http,
        scope,
        well_known(issuer, "oauth-authorization-server"),
        OAuthStage::AuthorizationMetadata,
    )?;
    AuthorizationAuthority::from_json(http.network, issuer, &v).map_err(|cause| {
        metadata_failure(
            scope.operation,
            OAuthStage::AuthorizationMetadata,
            cause,
            &r,
        )
    })
}

fn metadata_failure(
    operation: OAuthOperation,
    stage: OAuthStage,
    cause: metadata::MetadataFailure,
    response: &OAuthResponse,
) -> OAuthFailure {
    let mut failure = fail(operation, stage, OAuthPredicate::Metadata).observed(response);
    failure.cause.metadata_condition = Some(cause.field);
    failure
}
fn form(fields: Vec<(&str, &str)>) -> Vec<u8> {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    s.extend_pairs(fields);
    s.finish().into_bytes()
}
fn field<'a>(v: &'a Value, name: &str) -> Option<&'a str> {
    v.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}
fn nonce(
    response: &OAuthResponse,
    op: OAuthOperation,
    stage: OAuthStage,
) -> Result<DpopNonce, OAuthFailure> {
    let values = response.values("dpop-nonce");
    let first = values
        .first()
        .ok_or_else(|| fail(op, stage, OAuthPredicate::Nonce).observed(response))?;
    if values.iter().any(|v| v != first) {
        return Err(fail(op, stage, OAuthPredicate::Nonce).observed(response));
    }
    let text = std::str::from_utf8(first)
        .map_err(|_| fail(op, stage, OAuthPredicate::Nonce).observed(response))?;
    DpopNonce::parse(text.into())
        .map_err(|_| fail(op, stage, OAuthPredicate::Nonce).observed(response))
}
fn challenge(r: &OAuthResponse, namespace: DpopNonceNamespace) -> bool {
    match namespace {
        DpopNonceNamespace::Authorization => {
            r.status == 400
                && serde_json::from_slice::<Value>(&r.body)
                    .is_ok_and(|v| field(&v, "error") == Some("use_dpop_nonce"))
        }
        DpopNonceNamespace::Resource => {
            r.status == 401
                && r.values("www-authenticate")
                    .iter()
                    .any(auth_header_has_dpop_nonce_challenge)
        }
    }
}
#[allow(clippy::too_many_arguments)]
fn signed(
    http: &mut OAuthHttpClient,
    scope: &Scope,
    stage: OAuthStage,
    target: Url,
    method: Method,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    key: &PrivateKey,
    origin: &ServerOrigin,
    namespace: DpopNonceNamespace,
    nonces: &mut Nonces,
    access: Option<&str>,
    mut prepared_proof: Option<String>,
) -> Result<OAuthResponse, OAuthFailure> {
    for retry in 0..=1 {
        let proof = match prepared_proof.take() {
            Some(proof) => proof,
            None => dpop::proof(
                &mut http.runtime,
                key,
                method.as_str(),
                &target,
                nonces.get(origin, namespace),
                access,
            )
            .map_err(|f| f.at(scope.operation, stage))?,
        };
        let mut h = headers.clone();
        h.push(("dpop".into(), proof));
        if let Some(token) = access {
            h.push(("authorization".into(), format!("DPoP {token}")));
        }
        let r = http.execute(
            scope,
            stage,
            Request {
                method: method.clone(),
                target: target.clone(),
                headers: h,
                body: body.clone(),
            },
        )?;
        let n = nonce(&r, scope.operation, stage)?;
        nonces.put(origin, namespace, n);
        if challenge(&r, namespace) && retry == 0 {
            continue;
        }
        return Ok(r);
    }
    Err(fail(scope.operation, stage, OAuthPredicate::Nonce))
}

pub fn oauth_begin<S: OAuthSessionStore + ?Sized>(
    http: &mut OAuthHttpClient,
    store: &mut S,
    subject: OAuthLoginSubject,
    client: OAuthClient,
    control: OAuthExecutionControl,
) -> Result<OAuthAuthorization, OAuthFailure> {
    let op = OAuthOperation::Begin;
    if client
        .hosted_network
        .is_some_and(|network| network != http.network)
    {
        return Err(fail(op, OAuthStage::Input, OAuthPredicate::Client));
    }
    let scope = http.runtime.enter(op, control)?;
    let resource = ServerOrigin::parse(
        http.network,
        subject
            .identity
            .document()
            .pds_endpoint()
            .map_err(|_| fail(op, OAuthStage::Input, OAuthPredicate::Identity))?
            .ok_or_else(|| fail(op, OAuthStage::Input, OAuthPredicate::Resource))?,
    )
    .map_err(|_| fail(op, OAuthStage::Input, OAuthPredicate::Resource))?;
    let (v, r) = metadata(
        http,
        &scope,
        well_known(&resource, "oauth-protected-resource"),
        OAuthStage::ResourceMetadata,
    )?;
    let rm = ResourceMetadata::from_json(http.network, &resource, &v)
        .map_err(|cause| metadata_failure(op, OAuthStage::ResourceMetadata, cause, &r))?;
    let issuer = rm.authorization_server().clone();
    let a = authority(http, &scope, &issuer)?;
    let id = http.runtime.identity()?;
    let handle = OAuthPendingHandle {
        key: OAuthStoreKey {
            slot: OAuthStoreSlot::Pending,
            identity: id.0.clone(),
        },
    };
    let mut p = Pending {
        network: http.network,
        id,
        did: subject.identity.did().clone(),
        resource,
        issuer,
        token: a.token_endpoint().clone(),
        par: a.pushed_authorization_request_endpoint().clone(),
        authorization: a.authorization_endpoint().clone(),
        client,
        login_hint: Secret::parse(subject.login_hint)?,
        state: State::parse(neco_base64::encode_url(&http.runtime.random(32)?))?,
        verifier: Verifier::parse(neco_base64::encode_url(&http.runtime.random(48)?))?,
        key: PrivateKey::parse(http.runtime.key()?)?,
        nonces: Nonces::new(),
        receipt: None,
    };
    store
        .save(&handle.key, &p.encode()?)
        .map_err(|f| store_failure(op, OAuthStage::Pending, f))?;
    let scopes = p.client.scopes.text();
    let code_challenge =
        dpop::hash(p.verifier.text().as_bytes()).map_err(|f| f.at(op, OAuthStage::Crypto))?;
    let body = form(vec![
        ("response_type", "code"),
        ("client_id", p.client.id.as_str()),
        ("redirect_uri", p.client.redirect.as_str()),
        ("scope", &scopes),
        ("state", p.state.text()),
        ("code_challenge", &code_challenge),
        ("code_challenge_method", "S256"),
        ("login_hint", p.login_hint.text()),
    ]);
    let r = signed(
        http,
        &scope,
        OAuthStage::Par,
        p.par.clone(),
        Method::POST,
        vec![(
            "content-type".into(),
            "application/x-www-form-urlencoded".into(),
        )],
        body,
        &p.key,
        &p.issuer,
        DpopNonceNamespace::Authorization,
        &mut p.nonces,
        None,
        None,
    )?;
    let v = r.json(op, OAuthStage::Par, 201)?;
    let request_uri = field(&v, "request_uri")
        .ok_or_else(|| fail(op, OAuthStage::Par, OAuthPredicate::RequestUri).observed(&r))?;
    let expires_in = v
        .get("expires_in")
        .and_then(Value::as_u64)
        .ok_or_else(|| fail(op, OAuthStage::Par, OAuthPredicate::RequestUri).observed(&r))?;
    p.receipt = Some(
        ParReceipt::parse(request_uri.into(), expires_in)
            .map_err(|f| f.at(op, OAuthStage::Par).observed(&r))?,
    );
    store
        .save(&handle.key, &p.encode()?)
        .map_err(|f| store_failure(op, OAuthStage::Pending, f).observed(&r))?;
    let mut authorization_url = p.authorization;
    authorization_url
        .query_pairs_mut()
        .append_pair("client_id", p.client.id.as_str())
        .append_pair("request_uri", request_uri);
    Ok(OAuthAuthorization {
        pending: handle,
        authorization_url,
    })
}

fn tokens(
    v: &Value,
    pdid: &Did,
    requested: &Scopes,
    op: OAuthOperation,
    r: &OAuthResponse,
) -> Result<(Secret, RefreshState, Scopes), OAuthFailure> {
    let fail = |p| fail(op, OAuthStage::Token, p).observed(r);
    if field(v, "sub") != Some(pdid.as_str()) {
        return Err(fail(OAuthPredicate::Subject));
    }
    if !field(v, "token_type").is_some_and(|s| s.eq_ignore_ascii_case("DPoP")) {
        return Err(fail(OAuthPredicate::TokenType));
    }
    let scope = Scopes::parse(
        field(v, "scope")
            .ok_or_else(|| fail(OAuthPredicate::Scope))?
            .split(' ')
            .map(str::to_owned),
    )
    .map_err(|_| fail(OAuthPredicate::Scope))?;
    if !requested.includes(&scope) {
        return Err(fail(OAuthPredicate::Scope));
    }
    let access = Secret::parse(
        field(v, "access_token")
            .ok_or_else(|| fail(OAuthPredicate::Token))?
            .into(),
    )
    .map_err(|_| fail(OAuthPredicate::Token))?;
    let refresh = match v.get("refresh_token") {
        None => RefreshState::Unavailable,
        Some(Value::String(s)) => RefreshState::Available(
            Secret::parse(s.clone()).map_err(|_| fail(OAuthPredicate::Refresh))?,
        ),
        _ => return Err(fail(OAuthPredicate::Refresh)),
    };
    Ok((access, refresh, scope))
}
fn token_authority(
    network: OAuthNetwork,
    v: &Value,
    issuer: &ServerOrigin,
    resource: &ServerOrigin,
    op: OAuthOperation,
    r: &OAuthResponse,
) -> Result<(), OAuthFailure> {
    for (field, origin) in [("iss", issuer), ("resource", resource)] {
        if let Some(value) = v.get(field) {
            if value
                .as_str()
                .and_then(|s| ServerOrigin::parse(network, s).ok())
                .as_ref()
                != Some(origin)
            {
                return Err(fail(op, OAuthStage::Token, OAuthPredicate::Issuer).observed(r));
            }
        }
    }
    Ok(())
}
pub fn oauth_complete<S: OAuthSessionStore + ?Sized>(
    http: &mut OAuthHttpClient,
    store: &mut S,
    handle: &OAuthPendingHandle,
    callback_query: &str,
    control: OAuthExecutionControl,
) -> Result<StoredSession, OAuthFailure> {
    let op = OAuthOperation::Complete;
    let scope = http.runtime.enter(op, control)?;
    let b = store
        .load(&handle.key)
        .map_err(|f| store_failure(op, OAuthStage::Pending, f))?
        .ok_or_else(|| {
            OAuthFailure::new(op, OAuthStage::Pending, OAuthFailureKind::MissingSession)
        })?;
    let mut p = Pending::decode(http.network, &b).map_err(|f| f.at(op, OAuthStage::Pending))?;
    if p.receipt.is_none() {
        return Err(fail(op, OAuthStage::Pending, OAuthPredicate::RequestUri));
    }
    if p.id.0 != handle.key.identity {
        return Err(fail(op, OAuthStage::Pending, OAuthPredicate::Identity));
    }
    let mut query = std::collections::BTreeMap::new();
    for (k, v) in url::form_urlencoded::parse(callback_query.trim_start_matches('?').as_bytes()) {
        if query.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(fail(op, OAuthStage::Callback, OAuthPredicate::Callback));
        }
    }
    if query.get("state").map(String::as_str) != Some(p.state.text()) {
        return Err(fail(op, OAuthStage::Callback, OAuthPredicate::State));
    }
    if query
        .get("iss")
        .and_then(|s| ServerOrigin::parse(http.network, s).ok())
        .as_ref()
        != Some(&p.issuer)
    {
        return Err(fail(op, OAuthStage::Callback, OAuthPredicate::Issuer));
    }
    if let Some(error) = query.get("error") {
        let mut failure = fail(op, OAuthStage::Callback, OAuthPredicate::Callback);
        failure.server_error = OAuthErrorCode::parse(error.clone());
        return Err(failure);
    }
    let code = Secret::parse(
        query
            .remove("code")
            .ok_or_else(|| fail(op, OAuthStage::Callback, OAuthPredicate::Callback))?,
    )?;
    let body = form(vec![
        ("grant_type", "authorization_code"),
        ("client_id", p.client.id.as_str()),
        ("redirect_uri", p.client.redirect.as_str()),
        ("code", code.text()),
        ("code_verifier", p.verifier.text()),
    ]);
    http.runtime.remaining(&scope)?;
    store
        .remove(&handle.key)
        .map_err(|f| store_failure(op, OAuthStage::Pending, f))?;
    let r = signed(
        http,
        &scope,
        OAuthStage::Token,
        p.token.clone(),
        Method::POST,
        vec![(
            "content-type".into(),
            "application/x-www-form-urlencoded".into(),
        )],
        body,
        &p.key,
        &p.issuer,
        DpopNonceNamespace::Authorization,
        &mut p.nonces,
        None,
        None,
    )?;
    let v = r.json(op, OAuthStage::Token, 200)?;
    token_authority(http.network, &v, &p.issuer, &p.resource, op, &r)?;
    let (access, refresh, scope) = tokens(&v, &p.did, &p.client.scopes, op, &r)?;
    let session = StoredSession {
        binding: StoredSessionBinding::new(
            p.did,
            neco_atproto_xrpc::XrpcOrigin::parse(p.resource.as_url().as_str())
                .map_err(|_| fail(op, OAuthStage::Active, OAuthPredicate::Resource))?,
        ),
        credential: SessionCredential::OAuthDpop(OAuthDpopCredential {
            network: http.network,
            issuer: p.issuer,
            client: p.client,
            scope,
            key: p.key,
            nonces: p.nonces,
            access,
            refresh,
            generation: 0,
        }),
    };
    store
        .save(&session.store_key(), &session.encode()?)
        .map_err(|f| store_failure(op, OAuthStage::Active, f).observed(&r))?;
    Ok(session)
}
pub fn oauth_abandon<S: OAuthSessionStore + ?Sized>(
    store: &mut S,
    handle: &OAuthPendingHandle,
) -> Result<OAuthAbandonment, OAuthFailure> {
    let op = OAuthOperation::Abandon;
    if store
        .load(&handle.key)
        .map_err(|f| store_failure(op, OAuthStage::Pending, f))?
        .is_none()
    {
        return Ok(OAuthAbandonment::AlreadyTerminal);
    }
    store
        .remove(&handle.key)
        .map_err(|f| store_failure(op, OAuthStage::Pending, f))?;
    Ok(OAuthAbandonment::Abandoned)
}
fn active<S: OAuthSessionStore + ?Sized>(
    network: OAuthNetwork,
    store: &mut S,
    op: OAuthOperation,
) -> Result<StoredSession, OAuthFailure> {
    let b = store
        .load(&OAuthStoreKey::active())
        .map_err(|f| store_failure(op, OAuthStage::Active, f))?
        .ok_or_else(|| {
            OAuthFailure::new(op, OAuthStage::Active, OAuthFailureKind::MissingSession)
        })?;
    StoredSession::decode(network, &b).map_err(|f| f.at(op, OAuthStage::Active))
}
pub fn oauth_refresh<S: OAuthSessionStore + ?Sized>(
    http: &mut OAuthHttpClient,
    store: &mut S,
    control: OAuthExecutionControl,
) -> Result<StoredSession, OAuthFailure> {
    let op = OAuthOperation::Refresh;
    let scope = http.runtime.enter(op, control)?;
    let mut s = active(http.network, store, op)?;
    let SessionCredential::OAuthDpop(d) = &mut s.credential else {
        return Err(fail(op, OAuthStage::Active, OAuthPredicate::Refresh));
    };
    let refresh = match &d.refresh {
        RefreshState::Available(t) => t.clone(),
        RefreshState::Consumed => {
            return Err(OAuthFailure::new(
                op,
                OAuthStage::Active,
                OAuthFailureKind::Consumed,
            ))
        }
        RefreshState::Unavailable => {
            return Err(fail(op, OAuthStage::Active, OAuthPredicate::Refresh))
        }
    };
    let a = authority(http, &scope, &d.issuer)?;
    let generation = d
        .generation
        .checked_add(1)
        .ok_or_else(|| fail(op, OAuthStage::Active, OAuthPredicate::Generation))?;
    let body = form(vec![
        ("grant_type", "refresh_token"),
        ("client_id", d.client.id.as_str()),
        ("refresh_token", refresh.text()),
    ]);
    let prepared_proof = dpop::proof(
        &mut http.runtime,
        &d.key,
        "POST",
        a.token_endpoint(),
        d.nonces.get(&d.issuer, DpopNonceNamespace::Authorization),
        None,
    )
    .map_err(|f| f.at(op, OAuthStage::Token))?;
    http.runtime.remaining(&scope)?;
    d.refresh = RefreshState::Consumed;
    let bytes = s.encode()?;
    store
        .save(&s.store_key(), &bytes)
        .map_err(|f| store_failure(op, OAuthStage::Active, f))?;
    let SessionCredential::OAuthDpop(d) = &mut s.credential else {
        return Err(fail(op, OAuthStage::Active, OAuthPredicate::Refresh));
    };
    let result = signed(
        http,
        &scope,
        OAuthStage::Token,
        a.token_endpoint().clone(),
        Method::POST,
        vec![(
            "content-type".into(),
            "application/x-www-form-urlencoded".into(),
        )],
        body,
        &d.key,
        &d.issuer,
        DpopNonceNamespace::Authorization,
        &mut d.nonces,
        None,
        Some(prepared_proof),
    );
    store
        .save(&OAuthStoreKey::active(), &s.encode()?)
        .map_err(|f| result_store_failure(op, f, &result))?;
    let r = result?;
    let SessionCredential::OAuthDpop(d) = &mut s.credential else {
        return Err(fail(op, OAuthStage::Active, OAuthPredicate::Refresh));
    };
    let v = r.json(op, OAuthStage::Token, 200)?;
    let resource = ServerOrigin::parse(http.network, s.binding.resource().as_str())
        .map_err(|_| fail(op, OAuthStage::Active, OAuthPredicate::Resource))?;
    token_authority(http.network, &v, &d.issuer, &resource, op, &r)?;
    let (access, replacement, scope) = tokens(&v, s.binding.did(), &d.scope, op, &r)?;
    if !matches!(replacement, RefreshState::Available(_)) {
        return Err(fail(op, OAuthStage::Token, OAuthPredicate::Refresh).observed(&r));
    }
    d.access = access;
    d.refresh = replacement;
    d.scope = scope;
    d.generation = generation;
    store
        .save(&s.store_key(), &s.encode()?)
        .map_err(|f| store_failure(op, OAuthStage::Active, f).observed(&r))?;
    Ok(s)
}
pub(crate) struct ResourceFailure {
    pub(crate) cause: OAuthFailure,
    pub(crate) observation: Option<OAuthResponse>,
}
impl From<OAuthFailure> for ResourceFailure {
    fn from(cause: OAuthFailure) -> Self {
        Self {
            cause,
            observation: None,
        }
    }
}

pub(crate) struct ResourceEntry {
    scope: Scope,
    session: StoredSession,
}
impl ResourceEntry {
    pub(crate) fn session(&self) -> &StoredSession {
        &self.session
    }
}
pub(crate) fn resource_entry<S: OAuthSessionStore + ?Sized>(
    http: &mut OAuthHttpClient,
    store: &mut S,
    control: OAuthExecutionControl,
) -> Result<ResourceEntry, OAuthFailure> {
    let scope = http.runtime.enter(OAuthOperation::Resource, control)?;
    let session = active(http.network, store, OAuthOperation::Resource)?;
    Ok(ResourceEntry { scope, session })
}
pub(crate) fn resource_checked<S: OAuthSessionStore + ?Sized>(
    http: &mut OAuthHttpClient,
    store: &mut S,
    request: OAuthResourceRequest,
    entry: ResourceEntry,
) -> Result<OAuthResponse, ResourceFailure> {
    resource_with_session(http, store, request, entry.session, entry.scope)
}

pub fn oauth_resource<S: OAuthSessionStore + ?Sized>(
    http: &mut OAuthHttpClient,
    store: &mut S,
    request: OAuthResourceRequest,
    control: OAuthExecutionControl,
) -> Result<OAuthResponse, OAuthFailure> {
    let entry = resource_entry(http, store, control)?;
    resource_checked(http, store, request, entry).map_err(|failure| failure.cause)
}

fn resource_with_session<S: OAuthSessionStore + ?Sized>(
    http: &mut OAuthHttpClient,
    store: &mut S,
    request: OAuthResourceRequest,
    mut s: StoredSession,
    scope: Scope,
) -> Result<OAuthResponse, ResourceFailure> {
    let op = OAuthOperation::Resource;
    let req = request.inner;
    let resource = ServerOrigin::parse(http.network, s.binding.resource().as_str())
        .map_err(|_| fail(op, OAuthStage::Resource, OAuthPredicate::Resource))?;
    if req.target.origin() != resource.as_url().origin() {
        return Err(fail(op, OAuthStage::Resource, OAuthPredicate::Resource).into());
    }
    match &mut s.credential {
        SessionCredential::Bearer(b) => {
            let mut headers = req.headers;
            headers.push((
                "authorization".into(),
                format!("Bearer {}", b.access.text()),
            ));
            http.execute(
                &scope,
                OAuthStage::Resource,
                Request {
                    method: req.method,
                    target: req.target,
                    headers,
                    body: req.body,
                },
            )
            .map_err(ResourceFailure::from)
        }
        SessionCredential::OAuthDpop(d) => {
            let result = signed(
                http,
                &scope,
                OAuthStage::Resource,
                req.target,
                req.method,
                req.headers,
                req.body,
                &d.key,
                &resource,
                DpopNonceNamespace::Resource,
                &mut d.nonces,
                Some(d.access.text()),
                None,
            );
            let encoded = s.encode().map_err(|cause| ResourceFailure {
                cause,
                observation: result.as_ref().ok().cloned(),
            })?;
            store
                .save(&s.store_key(), &encoded)
                .map_err(|failure| ResourceFailure {
                    cause: result_store_failure(op, failure, &result),
                    observation: result.as_ref().ok().cloned(),
                })?;
            result.map_err(ResourceFailure::from)
        }
    }
}

fn result_store_failure(
    operation: OAuthOperation,
    cause: OAuthStoreFailure,
    result: &Result<OAuthResponse, OAuthFailure>,
) -> OAuthFailure {
    let mut failure = store_failure(operation, OAuthStage::Active, cause);
    match result {
        Ok(response) => failure = failure.observed(response),
        Err(cause) => {
            failure.dispatch = cause.dispatch.clone();
            failure.server = cause.server.clone();
            failure.server_error = cause.server_error.clone();
        }
    }
    failure
}

fn auth_header_has_dpop_nonce_challenge(value: impl AsRef<[u8]>) -> bool {
    parse_auth_challenges(value).is_some_and(|challenges| {
        challenges.iter().any(|challenge| {
            challenge.scheme.eq_ignore_ascii_case(b"DPoP")
                && matches!(&challenge.credentials, AuthCredentials::Parameters(parameters)
                    if parameters.iter().any(|parameter| parameter.name.eq_ignore_ascii_case(b"error")
                        && parameter.value.text() == b"use_dpop_nonce"))
        })
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AuthChallenge {
    scheme: Vec<u8>,
    credentials: AuthCredentials,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AuthCredentials {
    None,
    Token68(Vec<u8>),
    Parameters(Vec<AuthParam>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AuthParam {
    name: Vec<u8>,
    value: AuthParamValue,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AuthParamValue {
    Token(Vec<u8>),
    QuotedString(Vec<u8>),
}

impl AuthParamValue {
    fn text(&self) -> &[u8] {
        match self {
            Self::Token(value) | Self::QuotedString(value) => value,
        }
    }
}

fn parse_auth_challenges(value: impl AsRef<[u8]>) -> Option<Vec<AuthChallenge>> {
    let segments = auth_segments(value.as_ref())?;
    let mut challenges: Vec<AuthChallenge> = Vec::new();
    for segment in segments {
        if let Some(parameter) = parse_auth_parameter(segment) {
            let Some(AuthChallenge {
                credentials: AuthCredentials::Parameters(parameters),
                ..
            }) = challenges.last_mut()
            else {
                return None;
            };
            if parameters
                .iter()
                .any(|existing| existing.name.eq_ignore_ascii_case(&parameter.name))
            {
                return None;
            }
            parameters.push(parameter);
            continue;
        }
        let segment = trim_auth_ows(segment);
        let scheme_end = segment
            .iter()
            .position(|byte| *byte == b' ')
            .unwrap_or(segment.len());
        let scheme = &segment[..scheme_end];
        if scheme.is_empty() || !scheme.iter().copied().all(auth_token_byte) {
            return None;
        }
        let remainder = trim_auth_ows(&segment[scheme_end..]);
        let credentials = if remainder.is_empty() {
            AuthCredentials::None
        } else if let Some(parameter) = parse_auth_parameter(remainder) {
            AuthCredentials::Parameters(vec![parameter])
        } else if valid_token68(remainder) {
            AuthCredentials::Token68(remainder.to_vec())
        } else {
            return None;
        };
        challenges.push(AuthChallenge {
            scheme: scheme.to_vec(),
            credentials,
        });
    }
    (!challenges.is_empty()).then_some(challenges)
}

fn parse_auth_parameter(value: &[u8]) -> Option<AuthParam> {
    let equals = value.iter().position(|byte| *byte == b'=')?;
    let (name, value) = (&value[..equals], &value[equals + 1..]);
    let name = trim_auth_ows(name);
    if name.is_empty() || !name.iter().copied().all(auth_token_byte) {
        return None;
    }
    let value = trim_auth_ows(value);
    let parsed = if value.starts_with(b"\"") {
        AuthParamValue::QuotedString(auth_parameter_value(value)?)
    } else if !value.is_empty() && value.iter().copied().all(auth_token_byte) {
        AuthParamValue::Token(value.to_vec())
    } else {
        return None;
    };
    Some(AuthParam {
        name: name.to_vec(),
        value: parsed,
    })
}

fn valid_token68(value: &[u8]) -> bool {
    let split = value
        .iter()
        .rposition(|byte| *byte != b'=')
        .map_or(0, |index| index + 1);
    split > 0
        && value[..split]
            .iter()
            .copied()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte))
        && value[split..].iter().copied().all(|byte| byte == b'=')
}

fn auth_segments(value: &[u8]) -> Option<Vec<&[u8]>> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, byte) in value.iter().copied().enumerate() {
        if escaped {
            escaped = false;
        } else if quoted && byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if !quoted && byte == b',' {
            segments.push(trim_auth_ows(&value[start..index]));
            start = index + 1;
        }
    }
    if quoted || escaped {
        return None;
    }
    segments.push(trim_auth_ows(&value[start..]));
    (!segments.iter().any(|segment| segment.is_empty())).then_some(segments)
}

fn auth_parameter_value(value: &[u8]) -> Option<Vec<u8>> {
    if let Some(quoted) = value.strip_prefix(b"\"") {
        let mut result = Vec::new();
        let mut escaped = false;
        for (index, byte) in quoted.iter().copied().enumerate() {
            if escaped {
                if !auth_quoted_pair_byte(byte) {
                    return None;
                }
                result.push(byte);
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                return (index + 1 == quoted.len()).then_some(result);
            } else if !auth_qdtext_byte(byte) {
                return None;
            } else {
                result.push(byte);
            }
        }
        None
    } else if !value.is_empty() && value.iter().copied().all(auth_token_byte) {
        Some(value.to_owned())
    } else {
        None
    }
}

fn trim_auth_ows(mut value: &[u8]) -> &[u8] {
    while value
        .first()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[1..];
    }
    while value
        .last()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[..value.len() - 1];
    }
    value
}

fn auth_qdtext_byte(byte: u8) -> bool {
    matches!(byte, b'\t' | b' ' | b'!' | b'#'..=b'[' | b']'..=b'~' | 0x80..=0xff)
}

fn auth_quoted_pair_byte(byte: u8) -> bool {
    matches!(byte, b'\t' | b' ' | b'!'..=b'~' | 0x80..=0xff)
}

fn auth_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

#[cfg(test)]
pub(super) fn test_challenge(r: &OAuthResponse) -> bool {
    challenge(r, DpopNonceNamespace::Resource)
}
#[cfg(test)]
pub(super) fn test_nonce(r: &OAuthResponse) -> Result<(), OAuthFailure> {
    nonce(r, OAuthOperation::Resource, OAuthStage::Resource).map(|_| ())
}
