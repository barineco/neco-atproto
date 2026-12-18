use super::{
    http::{OAuthResponse, Request},
    metadata::{AuthorizationAuthority, ResourceMetadata, ServerOrigin},
    nonce::{NonceAccess, StoreNonces},
    nonce_retry::{send_with_dpop_nonce, send_with_dpop_nonce_report, wrap_report},
    runtime::Scope,
    slot::{
        plan_refresh_post, ConsumeOutcome, ConsumePurpose, ConsumeRejection, ExchangeDisposition,
        NoncePutOutcome, Occupant, RefreshConsumer, StoreWriteOutcome,
    },
    store::{NonceKey, PendingKey},
    values::{
        endpoint, DpopNonceNamespace, NonceWire, Nonces, PrivateKey, Scopes, Secret, State,
        Verifier,
    },
    *,
};
use crate::credentials::{
    OAuthDpopCredential, RefreshState, SessionCredential, StoredSession, StoredSessionBinding,
};
use crate::http_url::HttpUrl;
use crate::refresh_exchange::{
    ExchangeOperation, ExchangeReport, RefreshExchange, UnknownCause, UnknownFailure,
};
use neco_atproto_core::Did;
use neco_atproto_identity::IdentityInfo;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fmt, time::Duration};
use url::Url;

const DEFAULT_REFRESH_LOCK_WAIT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct OAuthClient {
    id: Url,
    redirect: Url,
    scopes: Scopes,
    hosted_network: Option<OAuthNetwork>,
}
impl OAuthClient {
    pub fn loopback(
        callback: HttpUrl,
        scopes: impl IntoIterator<Item = String>,
    ) -> Result<Self, OAuthFailure> {
        let callback = callback.into_url();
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
        let mut id = Url::parse("http://localhost/").map_err(|cause| {
            fail_with_source(
                OAuthOperation::Begin,
                OAuthStage::Input,
                OAuthPredicate::Client,
                "client",
                cause,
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
        id: HttpUrl,
        redirect: HttpUrl,
        scopes: impl IntoIterator<Item = String>,
    ) -> Result<Self, OAuthFailure> {
        let id = id.into_url();
        let redirect = redirect.into_url();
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
        let id = Url::parse(id).map_err(|cause| {
            fail_with_source(
                OAuthOperation::Decode,
                OAuthStage::Input,
                OAuthPredicate::Client,
                "client_id",
                cause,
            )
        })?;
        let redirect = Url::parse(redirect).map_err(|cause| {
            fail_with_source(
                OAuthOperation::Decode,
                OAuthStage::Input,
                OAuthPredicate::Client,
                "redirect",
                cause,
            )
        })?;
        if id.scheme() == "http"
            && id.host_str() == Some("localhost")
            && id.path() == "/"
            && id.query_pairs().any(|(name, _)| name == "redirect_uri")
        {
            let client = Self::loopback(HttpUrl::from_url(redirect), scopes)?;
            if id != client.id {
                return Err(fail(
                    OAuthOperation::Decode,
                    OAuthStage::Input,
                    OAuthPredicate::Client,
                ));
            }
            Ok(client)
        } else {
            Self::hosted(
                network,
                HttpUrl::from_url(id),
                HttpUrl::from_url(redirect),
                scopes,
            )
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
    key: PendingKey,
}
impl OAuthPendingHandle {
    pub fn store_key(&self) -> &PendingKey {
        &self.key
    }
}
pub struct OAuthAuthorization {
    pub pending: OAuthPendingHandle,
    pub authorization_url: HttpUrl,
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
        let b = serde_json::to_vec(&w).map_err(|cause| {
            fail_with_source(
                OAuthOperation::Decode,
                OAuthStage::Pending,
                OAuthPredicate::Schema,
                "pending",
                cause,
            )
        })?;
        OAuthStoredBytes::from_bytes(b).map_err(|cause| {
            fail_with_source(
                OAuthOperation::Decode,
                OAuthStage::Pending,
                OAuthPredicate::Schema,
                "stored_bytes",
                cause,
            )
        })
    }
    fn decode(network: OAuthNetwork, bytes: &OAuthStoredBytes) -> Result<Self, OAuthFailure> {
        let w: PendingWire = serde_json::from_slice(bytes.as_bytes()).map_err(|cause| {
            fail_with_source(
                OAuthOperation::Decode,
                OAuthStage::Pending,
                OAuthPredicate::Schema,
                "pending",
                cause,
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
        let issuer = ServerOrigin::parse(network, &w.issuer).map_err(|cause| {
            fail_with_source(
                OAuthOperation::Decode,
                OAuthStage::Pending,
                OAuthPredicate::Issuer,
                "issuer",
                cause,
            )
        })?;
        Ok(Self {
            network,
            id: OAuthDispatchId(w.id),
            did: Did::new(w.did).map_err(|cause| {
                fail_with_source(
                    OAuthOperation::Decode,
                    OAuthStage::Pending,
                    OAuthPredicate::Subject,
                    "did",
                    cause,
                )
            })?,
            resource: ServerOrigin::parse(network, &w.resource).map_err(|cause| {
                fail_with_source(
                    OAuthOperation::Decode,
                    OAuthStage::Pending,
                    OAuthPredicate::Resource,
                    "resource",
                    cause,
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
            key: PrivateKey::parse(neco_base64::decode_url_strict(&w.key).map_err(|cause| {
                fail_with_source(
                    OAuthOperation::Decode,
                    OAuthStage::Pending,
                    OAuthPredicate::Key,
                    "key",
                    cause,
                )
            })?)?,
        })
    }
}
pub(super) fn fail(op: OAuthOperation, stage: OAuthStage, p: OAuthPredicate) -> OAuthFailure {
    OAuthFailure::predicate(op, stage, p)
}
pub(super) fn fail_with_source(
    op: OAuthOperation,
    stage: OAuthStage,
    p: OAuthPredicate,
    field: &'static str,
    source: impl std::error::Error + Send + Sync + 'static,
) -> OAuthFailure {
    let mut failure = fail(op, stage, p);
    failure.cause.field = Some(field);
    failure.cause.source = Some(std::sync::Arc::new(source));
    failure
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
pub(super) fn field<'a>(v: &'a Value, name: &str) -> Option<&'a str> {
    v.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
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
    let resource = {
        let document = subject.identity.document();
        let endpoint = document
            .pds_endpoint()
            .map_err(|cause| {
                fail_with_source(
                    op,
                    OAuthStage::Input,
                    OAuthPredicate::Identity,
                    "pds_endpoint",
                    cause.clone(),
                )
            })?
            .ok_or_else(|| fail(op, OAuthStage::Input, OAuthPredicate::Resource))?;
        ServerOrigin::parse(http.network, endpoint).map_err(|cause| {
            fail_with_source(
                op,
                OAuthStage::Input,
                OAuthPredicate::Resource,
                "resource",
                cause,
            )
        })?
    };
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
        key: PendingKey::new(id.0.clone()),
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
    let (raw_par, observed_par_nonce) = send_with_dpop_nonce(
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
    );
    if let Some(nonce) = observed_par_nonce {
        p.nonces
            .put(&p.issuer, DpopNonceNamespace::Authorization, nonce);
    }
    let r = raw_par?;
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
        authorization_url: HttpUrl::from_url(authorization_url),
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
    .map_err(|cause| {
        fail_with_source(op, OAuthStage::Token, OAuthPredicate::Scope, "scope", cause).observed(r)
    })?;
    if !requested.includes(&scope) {
        return Err(fail(OAuthPredicate::Scope));
    }
    let access = Secret::parse(
        field(v, "access_token")
            .ok_or_else(|| fail(OAuthPredicate::Token))?
            .into(),
    )
    .map_err(|cause| {
        fail_with_source(
            op,
            OAuthStage::Token,
            OAuthPredicate::Token,
            "access_token",
            cause,
        )
        .observed(r)
    })?;
    let refresh = match v.get("refresh_token") {
        None => RefreshState::Unavailable,
        Some(Value::String(s)) => {
            RefreshState::Available(Secret::parse(s.clone()).map_err(|cause| {
                fail_with_source(
                    op,
                    OAuthStage::Token,
                    OAuthPredicate::Refresh,
                    "refresh_token",
                    cause,
                )
                .observed(r)
            })?)
        }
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
    if p.id.0 != handle.key.opaque_id() {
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
    let r_before = store
        .read_active()
        .map_err(|f| store_failure(op, OAuthStage::Active, f))?
        .revision;
    let (raw_token, observed_token_nonce) = send_with_dpop_nonce(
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
    );
    if let Some(nonce) = observed_token_nonce {
        p.nonces
            .put(&p.issuer, DpopNonceNamespace::Authorization, nonce);
    }
    let r = raw_token?;
    let v = r.json(op, OAuthStage::Token, 200)?;
    token_authority(http.network, &v, &p.issuer, &p.resource, op, &r)?;
    let (access, refresh, scope) = tokens(&v, &p.did, &p.client.scopes, op, &r)?;
    let session = StoredSession {
        binding: StoredSessionBinding::new(
            p.did,
            neco_atproto_xrpc::XrpcOrigin::parse(p.resource.as_url().as_str()).map_err(
                |cause| {
                    fail_with_source(
                        op,
                        OAuthStage::Active,
                        OAuthPredicate::Resource,
                        "resource",
                        cause,
                    )
                },
            )?,
        ),
        credential: SessionCredential::OAuthDpop(OAuthDpopCredential {
            network: http.network,
            issuer: p.issuer,
            client: p.client,
            scope,
            key: p.key,
            access,
            refresh,
        }),
    };
    store
        .replace_active(r_before, Occupant::Session(session.clone()))
        .map_err(|f| store_failure(op, OAuthStage::Active, f).observed(&r))?;
    {
        let mut store_nonces = StoreNonces::new(store);
        for ((origin, namespace), nonce) in p.nonces.iter() {
            let key = NonceKey::new(origin, *namespace);
            store_nonces
                .put(&key, nonce)
                .map_err(|f| store_failure(op, OAuthStage::Active, f).observed(&r))?;
        }
    }
    store
        .remove(&handle.key)
        .map_err(|f| store_failure(op, OAuthStage::Pending, f).observed(&r))?;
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
    let record = store
        .read_active()
        .map_err(|f| store_failure(op, OAuthStage::Active, f))?;
    let Occupant::Session(session) = record.value else {
        return Err(OAuthFailure::new(
            op,
            OAuthStage::Active,
            OAuthFailureKind::MissingSession,
        ));
    };
    if let SessionCredential::OAuthDpop(d) = &session.credential {
        if d.network != network {
            return Err(OAuthFailure::new(
                op,
                OAuthStage::Active,
                OAuthFailureKind::Decode,
            ));
        }
    }
    Ok(session)
}
pub fn oauth_refresh<S: OAuthSessionStore + ?Sized>(
    http: &mut OAuthHttpClient,
    store: &mut S,
    control: OAuthExecutionControl,
) -> Result<ExchangeReport<StoredSession>, OAuthFailure> {
    let op = OAuthOperation::Refresh;
    let scope = http.runtime.enter(op, control)?;
    let before = store
        .read_active()
        .map_err(|f| store_failure(op, OAuthStage::Active, f))?;
    let Occupant::Session(s_before) = before.value else {
        return Err(OAuthFailure::new(
            op,
            OAuthStage::Active,
            OAuthFailureKind::MissingSession,
        ));
    };
    let SessionCredential::OAuthDpop(d_before) = &s_before.credential else {
        return Err(fail(op, OAuthStage::Active, OAuthPredicate::Refresh));
    };
    if d_before.network != http.network {
        return Err(OAuthFailure::new(
            op,
            OAuthStage::Active,
            OAuthFailureKind::Decode,
        ));
    }
    let preflight = if let RefreshState::Available(refresh) = &d_before.refresh {
        let a = authority(http, &scope, &d_before.issuer)?;
        let initial_nonce = StoreNonces::new(store)
            .get(&NonceKey::new(
                &d_before.issuer,
                DpopNonceNamespace::Authorization,
            ))
            .map_err(|f| store_failure(op, OAuthStage::Active, f))?;
        let prepared_proof = dpop::proof(
            &mut http.runtime,
            &d_before.key,
            "POST",
            a.token_endpoint(),
            initial_nonce.as_ref().map(|n| n.text()),
            None,
        )
        .map_err(|f| f.at(op, OAuthStage::Token))?;
        http.runtime.remaining(&scope)?;
        Some((a, refresh.clone(), prepared_proof))
    } else {
        None
    };

    let grant = match store
        .consume(
            before.revision,
            ConsumePurpose::Refresh,
            DEFAULT_REFRESH_LOCK_WAIT,
        )
        .map_err(|f| store_failure(op, OAuthStage::Active, f))?
    {
        ConsumeOutcome::Grant(grant) => grant,
        ConsumeOutcome::AlreadyRefreshed(reread) => {
            if let SessionCredential::OAuthDpop(d) = &reread.value.credential {
                if d.network != http.network {
                    return Err(OAuthFailure::new(
                        op,
                        OAuthStage::Active,
                        OAuthFailureKind::Decode,
                    ));
                }
            }
            return Ok(ExchangeReport::NotChallenged(RefreshExchange::Accepted(
                reread.value,
            )));
        }
        ConsumeOutcome::Rejected(ConsumeRejection::MissingSession) => {
            return Err(OAuthFailure::new(
                op,
                OAuthStage::Active,
                OAuthFailureKind::MissingSession,
            ));
        }
        ConsumeOutcome::Rejected(ConsumeRejection::RefreshConsumed) => {
            return Err(OAuthFailure::new(
                op,
                OAuthStage::Active,
                OAuthFailureKind::Consumed,
            ));
        }
        ConsumeOutcome::Rejected(ConsumeRejection::MissingRefreshToken)
        | ConsumeOutcome::Cleared(_) => {
            return Err(fail(op, OAuthStage::Active, OAuthPredicate::Refresh));
        }
        ConsumeOutcome::Rejected(ConsumeRejection::Superseded { expected, found }) => {
            return Err(store_failure(
                op,
                OAuthStage::Active,
                OAuthStoreFailure::superseded(expected, found),
            ));
        }
    };

    let (a, refresh, prepared_proof) = match preflight {
        Some(parts) => parts,
        None => {
            let mut s_grant = grant.session().clone();
            let SessionCredential::OAuthDpop(d_grant) = &mut s_grant.credential else {
                return Err(fail(op, OAuthStage::Active, OAuthPredicate::Refresh));
            };
            let refresh = match &d_grant.refresh {
                RefreshState::Available(t) => t.clone(),
                _ => return Err(fail(op, OAuthStage::Active, OAuthPredicate::Refresh)),
            };
            let a = match authority(http, &scope, &d_grant.issuer) {
                Ok(a) => a,
                Err(err) => {
                    let _ = grant.restore(store);
                    return Err(err);
                }
            };
            let initial_nonce = match StoreNonces::new(store).get(&NonceKey::new(
                &d_grant.issuer,
                DpopNonceNamespace::Authorization,
            )) {
                Ok(n) => n,
                Err(err) => {
                    let _ = grant.restore(store);
                    return Err(store_failure(op, OAuthStage::Active, err));
                }
            };
            let proof = match dpop::proof(
                &mut http.runtime,
                &d_grant.key,
                "POST",
                a.token_endpoint(),
                initial_nonce.as_ref().map(|n| n.text()),
                None,
            ) {
                Ok(p) => p,
                Err(err) => {
                    let _ = grant.restore(store);
                    return Err(err.at(op, OAuthStage::Token));
                }
            };
            (a, refresh, proof)
        }
    };

    let mut s = grant.session().clone();
    let SessionCredential::OAuthDpop(d) = &mut s.credential else {
        return Err(fail(op, OAuthStage::Active, OAuthPredicate::Refresh));
    };
    let issuer_origin = d.issuer.clone();
    let body = form(vec![
        ("grant_type", "refresh_token"),
        ("client_id", d.client.id.as_str()),
        ("refresh_token", refresh.text()),
    ]);
    let outcome = {
        let mut store_nonces = StoreNonces::new(store);
        send_with_dpop_nonce_report(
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
            &issuer_origin,
            DpopNonceNamespace::Authorization,
            &mut store_nonces,
            None,
            Some(prepared_proof),
            ExchangeOperation::OAuthRefresh,
        )
    };
    let observed_nonce = outcome.observed_nonce;
    let nonce_key = NonceKey::new(&issuer_origin, DpopNonceNamespace::Authorization);

    enum ValidationOutcome {
        Accepted { retried: bool, next: StoredSession },
        InvalidSchema { retried: bool, cause: UnknownCause },
    }

    let final_report: ExchangeReport<StoredSession> = match outcome.report {
        ExchangeReport::NotChallenged(RefreshExchange::Accepted(r)) => {
            match validate_refresh_response(http.network, &r, &mut s, op) {
                Ok(()) => ValidationOutcome::Accepted {
                    retried: false,
                    next: s,
                },
                Err(Err(err)) => {
                    drop(grant);
                    return Err(err);
                }
                Err(Ok(cause)) => ValidationOutcome::InvalidSchema {
                    retried: false,
                    cause,
                },
            }
            .into_report()
        }
        ExchangeReport::Retried(RefreshExchange::Accepted(r)) => {
            match validate_refresh_response(http.network, &r, &mut s, op) {
                Ok(()) => ValidationOutcome::Accepted {
                    retried: true,
                    next: s,
                },
                Err(Err(err)) => {
                    drop(grant);
                    return Err(err);
                }
                Err(Ok(cause)) => ValidationOutcome::InvalidSchema {
                    retried: true,
                    cause,
                },
            }
            .into_report()
        }
        ExchangeReport::NotChallenged(RefreshExchange::NotSent(failure)) => {
            ExchangeReport::NotChallenged(RefreshExchange::NotSent(failure))
        }
        ExchangeReport::NotChallenged(RefreshExchange::Rejected(rejection)) => {
            ExchangeReport::NotChallenged(RefreshExchange::Rejected(rejection))
        }
        ExchangeReport::NotChallenged(RefreshExchange::Unknown(failure)) => {
            ExchangeReport::NotChallenged(RefreshExchange::Unknown(failure))
        }
        ExchangeReport::Retried(RefreshExchange::NotSent(failure)) => {
            ExchangeReport::Retried(RefreshExchange::NotSent(failure))
        }
        ExchangeReport::Retried(RefreshExchange::Rejected(rejection)) => {
            ExchangeReport::Retried(RefreshExchange::Rejected(rejection))
        }
        ExchangeReport::Retried(RefreshExchange::Unknown(failure)) => {
            ExchangeReport::Retried(RefreshExchange::Unknown(failure))
        }
        ExchangeReport::ChallengedAgain(observation) => {
            ExchangeReport::ChallengedAgain(observation)
        }
    };

    impl ValidationOutcome {
        fn into_report(self) -> ExchangeReport<StoredSession> {
            match self {
                Self::Accepted { retried, next } => {
                    wrap_report(retried, RefreshExchange::Accepted(next))
                }
                Self::InvalidSchema { retried, cause } => wrap_report(
                    retried,
                    RefreshExchange::Unknown(UnknownFailure {
                        operation: ExchangeOperation::OAuthRefresh,
                        cause,
                    }),
                ),
            }
        }
    }

    let disposition = ExchangeDisposition::from_report(&final_report);
    let write_result = match disposition {
        ExchangeDisposition::NotSent => grant.restore(store).map(|_| ()),
        ExchangeDisposition::Accepted => match &final_report {
            ExchangeReport::NotChallenged(RefreshExchange::Accepted(next))
            | ExchangeReport::Retried(RefreshExchange::Accepted(next)) => grant
                .complete(store, Occupant::Session(next.clone()))
                .map(|_| ()),
            _ => Err(OAuthStoreFailure::InvalidBytes),
        },
        ExchangeDisposition::Rejected | ExchangeDisposition::Unknown(_) => {
            drop(grant);
            Ok(())
        }
    };
    let write_outcome = if matches!(
        disposition,
        ExchangeDisposition::Rejected | ExchangeDisposition::Unknown(_)
    ) {
        StoreWriteOutcome::NotNeeded
    } else {
        StoreWriteOutcome::from_result(&write_result)
    };
    if let Err(err) = write_result {
        let _ = plan_refresh_post(disposition, write_outcome, NoncePutOutcome::NoneOrOk);
        return Err(result_store_failure(op, err, &outcome.raw));
    }

    let nonce_put_result = match observed_nonce {
        Some(nonce) => StoreNonces::new(store).put(&nonce_key, &nonce),
        None => Ok(()),
    };
    let nonce_outcome = match &nonce_put_result {
        Ok(()) => NoncePutOutcome::NoneOrOk,
        Err(_) => NoncePutOutcome::Io,
    };
    let _decision = plan_refresh_post(disposition, write_outcome, nonce_outcome);
    if let Err(err) = nonce_put_result {
        return Err(result_store_failure(op, err, &outcome.raw));
    }

    Ok(final_report)
}

fn validate_refresh_response(
    network: OAuthNetwork,
    r: &OAuthResponse,
    s: &mut StoredSession,
    op: OAuthOperation,
) -> Result<(), Result<UnknownCause, OAuthFailure>> {
    let SessionCredential::OAuthDpop(d) = &mut s.credential else {
        return Err(Err(fail(op, OAuthStage::Active, OAuthPredicate::Refresh)));
    };
    let Ok(v) = r.json(op, OAuthStage::Token, 200) else {
        let cause = if r.status != 200 {
            UnknownCause::UnexpectedStatus(r.status)
        } else {
            UnknownCause::MalformedResponseBody
        };
        return Err(Ok(cause));
    };
    let resource =
        ServerOrigin::parse(network, s.binding.resource().as_str()).map_err(|cause| {
            Err(fail_with_source(
                op,
                OAuthStage::Active,
                OAuthPredicate::Resource,
                "resource",
                cause,
            ))
        })?;
    if token_authority(network, &v, &d.issuer, &resource, op, r).is_err() {
        return Err(Ok(UnknownCause::InvalidResponseSchema));
    }
    let Ok((access, replacement, scope)) = tokens(&v, s.binding.did(), &d.scope, op, r) else {
        return Err(Ok(UnknownCause::InvalidResponseSchema));
    };
    if !matches!(replacement, RefreshState::Available(_)) {
        return Err(Ok(UnknownCause::InvalidResponseSchema));
    }
    d.access = access;
    d.refresh = replacement;
    d.scope = scope;
    Ok(())
}
pub(crate) struct ResourceFailure {
    pub(crate) cause: OAuthFailure,
    pub(crate) observation: Option<OAuthResponse>,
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
    let resource =
        ServerOrigin::parse(http.network, s.binding.resource().as_str()).map_err(|cause| {
            ResourceFailure {
                cause: fail_with_source(
                    op,
                    OAuthStage::Resource,
                    OAuthPredicate::Resource,
                    "resource",
                    cause,
                ),
                observation: None,
            }
        })?;
    if req.target.origin() != resource.as_url().origin() {
        return Err(ResourceFailure {
            cause: fail(op, OAuthStage::Resource, OAuthPredicate::Resource),
            observation: None,
        });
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
            .map_err(|cause| ResourceFailure {
                cause,
                observation: None,
            })
        }
        SessionCredential::OAuthDpop(d) => {
            let mut store_nonces = StoreNonces::new(store);
            let (result, observed_nonce) = send_with_dpop_nonce(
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
                &mut store_nonces,
                Some(d.access.text()),
                None,
            );
            if let Some(nonce) = observed_nonce {
                let key = NonceKey::new(&resource, DpopNonceNamespace::Resource);
                store_nonces
                    .put(&key, &nonce)
                    .map_err(|failure| ResourceFailure {
                        cause: result_store_failure(op, failure, &result),
                        observation: result.as_ref().ok().cloned(),
                    })?;
            }
            result.map_err(|cause| ResourceFailure {
                cause,
                observation: None,
            })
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

pub(super) fn auth_header_has_dpop_nonce_challenge(value: impl AsRef<[u8]>) -> bool {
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
        let (scheme, rest) = match segment.iter().position(|byte| *byte == b' ') {
            Some(pos) => (segment.get(..pos)?, segment.get(pos..)?),
            None => (segment, &b""[..]),
        };
        if scheme.is_empty() || !scheme.iter().copied().all(auth_token_byte) {
            return None;
        }
        let remainder = trim_auth_ows(rest);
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
    let name = value.get(..equals)?;
    let value = value.get(equals + 1..)?;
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
        && value.get(..split).is_some_and(|head| {
            head.iter()
                .copied()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/".contains(&byte))
        })
        && value
            .get(split..)
            .is_some_and(|tail| tail.iter().copied().all(|byte| byte == b'='))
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
            segments.push(trim_auth_ows(value.get(start..index)?));
            start = index + 1;
        }
    }
    if quoted || escaped {
        return None;
    }
    segments.push(trim_auth_ows(value.get(start..)?));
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
    while let Some((first, rest)) = value.split_first() {
        if matches!(first, b' ' | b'\t') {
            value = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = value.split_last() {
        if matches!(last, b' ' | b'\t') {
            value = rest;
        } else {
            break;
        }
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
    super::nonce_retry::challenge(r, DpopNonceNamespace::Resource)
}
#[cfg(test)]
pub(super) fn test_nonce(r: &OAuthResponse) -> Result<(), OAuthFailure> {
    super::nonce_retry::nonce(r, OAuthOperation::Resource, OAuthStage::Resource).map(|_| ())
}
