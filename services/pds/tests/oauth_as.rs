use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use neco_atproto::oauth::{
    oauth_begin, oauth_complete, oauth_refresh, oauth_resource,
    slot::{Occupant, RefreshLockGuard, SessionRevision, Versioned},
    store::{NonceKey, PendingKey},
    DpopNonce, OAuthClient, OAuthExecutionControl, OAuthHttpClient, OAuthLoginSubject,
    OAuthNetwork, OAuthResourceRequest, OAuthSessionStore, OAuthStoreFailure, OAuthStoredBytes,
};
use neco_atproto_core::{AtIdentifier, Did};
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::resolver::{
    IdentityResolver, IdentityTransport, ResolutionEnvironment, ResolutionObservation,
    ResolvingIdentity,
};
use neco_atproto_identity::types::SourceKind;
use neco_atproto_pds::{LocalPdsLaunch, LocalPdsRuntime, LocalPdsStorage, RunningLocalPds};
use necoherence::network_effect::HostConfiguration;
use serde_json::{json, Value};
use url::Url;

const P256_PRIME: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];

const P256_CURVE_B: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

struct MemoryOAuthStore {
    pending: BTreeMap<PendingKey, OAuthStoredBytes>,
    active: Versioned<Occupant>,
    nonces: BTreeMap<NonceKey, DpopNonce>,
}

impl Default for MemoryOAuthStore {
    fn default() -> Self {
        Self {
            pending: BTreeMap::new(),
            active: Versioned::new(SessionRevision::new(1, 1), Occupant::Vacant),
            nonces: BTreeMap::new(),
        }
    }
}

impl OAuthSessionStore for MemoryOAuthStore {
    fn load(&mut self, key: &PendingKey) -> Result<Option<OAuthStoredBytes>, OAuthStoreFailure> {
        Ok(self.pending.get(key).cloned())
    }

    fn save(
        &mut self,
        key: &PendingKey,
        bytes: &OAuthStoredBytes,
    ) -> Result<(), OAuthStoreFailure> {
        self.pending.insert(key.clone(), bytes.clone());
        Ok(())
    }

    fn remove(&mut self, key: &PendingKey) -> Result<(), OAuthStoreFailure> {
        self.pending.remove(key);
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

struct StaticDidTransport {
    did: String,
    document: Vec<u8>,
}

impl IdentityTransport for StaticDidTransport {
    fn resolve_handle(
        &mut self,
        handle: &neco_atproto_core::Handle,
    ) -> Result<ResolutionObservation, IdentityFailure> {
        Err(IdentityFailure::new(
            IdentityFailureKind::HandleNotFound,
            "resolve_handle",
            handle.as_str(),
            "local-pds",
            "handle resolution not used in test transport",
        ))
    }

    fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
        if did.as_str() == self.did {
            Ok(ResolutionObservation::new(
                "resolve_did",
                "local-pds",
                self.document.clone(),
                SourceKind::Plc,
            ))
        } else {
            Err(IdentityFailure::new(
                IdentityFailureKind::DidNotFound,
                "resolve_did",
                did.as_str(),
                "local-pds",
                "unexpected DID",
            ))
        }
    }
}

fn extract_access_token(session: &neco_atproto::credentials::StoredSession) -> String {
    let v: Value = serde_json::from_slice(session.encode().unwrap().as_bytes()).unwrap();
    v["session"]["credential"]["access"]
        .as_str()
        .or_else(|| v["credential"]["access"].as_str())
        .or_else(|| v["credential"]["OAuthDpop"]["access"].as_str())
        .expect("encoded OAuthDpop access token")
        .to_owned()
}

struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawHttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

fn http_request(method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> RawHttpResponse {
    let parsed = Url::parse(url).expect("valid URL");
    let host = parsed.host_str().expect("host");
    let port = parsed.port().unwrap_or(80);
    let addr = format!("{host}:{port}");
    let mut path_and_query = parsed.path().to_owned();
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let mut stream = TcpStream::connect(&addr).expect("connect to local PDS");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("read timeout");

    let mut req = format!("{method} {path_and_query} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write headers");
    stream.write_all(body).expect("write body");
    stream.flush().expect("flush");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header boundary");
    let header_text = std::str::from_utf8(&raw[..header_end]).expect("utf8 headers");
    let mut lines = header_text.lines();
    let status_line = lines.next().expect("status line");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status code");
    let mut parsed_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            parsed_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    RawHttpResponse {
        status,
        headers: parsed_headers,
        body: raw[header_end + 4..].to_vec(),
    }
}

fn wait_ready(endpoint: &str) {
    for _ in 0..100 {
        let url = format!("{endpoint}/xrpc/com.atproto.server.describeServer");
        let parsed = Url::parse(&url).unwrap();
        let addr = format!(
            "{}:{}",
            parsed.host_str().unwrap(),
            parsed.port().unwrap_or(80)
        );
        if TcpStream::connect(&addr).is_ok() {
            let resp = http_request("GET", &url, &[], &[]);
            if resp.status == 200 {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("local PDS did not become ready at {endpoint}");
}

fn create_account(endpoint: &str, handle: &str, password: &str) -> (String, String) {
    let body = serde_json::to_vec(&json!({
        "handle": handle,
        "email": format!("{handle}@example.test"),
        "password": password,
    }))
    .unwrap();
    let resp = http_request(
        "POST",
        &format!("{endpoint}/xrpc/com.atproto.server.createAccount"),
        &[("content-type", "application/json")],
        &body,
    );
    assert_eq!(
        resp.status,
        200,
        "createAccount failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let json = resp.json();
    let did = json["did"].as_str().expect("did").to_owned();
    let access_jwt = json["accessJwt"].as_str().expect("accessJwt").to_owned();
    (did, access_jwt)
}

fn build_login_subject(endpoint: &str, did: &str, handle: &str) -> OAuthLoginSubject {
    let doc_resp = http_request("GET", &format!("{endpoint}/{did}"), &[], &[]);
    assert_eq!(doc_resp.status, 200, "PLC document must be served");
    let mut resolver = ResolvingIdentity::new(
        StaticDidTransport {
            did: did.to_owned(),
            document: doc_resp.body,
        },
        ResolutionEnvironment::Public,
    );
    let identity = resolver
        .resolve_identity(&AtIdentifier::Did(Did::new(did).unwrap()))
        .expect("resolve local identity");
    OAuthLoginSubject {
        identity,
        login_hint: handle.to_owned(),
    }
}

fn dev_http_client() -> OAuthHttpClient {
    OAuthHttpClient::new(
        OAuthNetwork::Development,
        HostConfiguration {
            request_body_limit: 65536u64.into(),
            response_body_limit: 65536u64.into(),
            cancellation: None,
            monotonic_clock: None,
        },
        Duration::from_secs(10),
    )
    .expect("OAuthHttpClient")
}

fn extract_hidden_input(html: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let start = html.find(&marker).expect("hidden input present") + marker.len();
    let end = html[start..].find('"').expect("closing quote");
    html[start..start + end]
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

fn form_encode(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.extend_pairs(pairs.iter().copied());
    ser.finish().into_bytes()
}

fn extract_consent_cookie_pair(resp: &RawHttpResponse) -> String {
    let raw = resp
        .header("set-cookie")
        .expect("Set-Cookie header expected");
    let pair = raw
        .split(';')
        .next()
        .expect("cookie name=value pair")
        .trim();
    assert!(
        pair.starts_with("neco_oauth_consent_"),
        "unexpected Set-Cookie header: {raw}"
    );
    pair.to_owned()
}

fn assert_no_store_headers(resp: &RawHttpResponse) {
    assert_eq!(
        resp.header("cache-control"),
        Some("no-store"),
        "cache-control: no-store must be set"
    );
    assert_eq!(
        resp.header("pragma"),
        Some("no-cache"),
        "pragma: no-cache must be set"
    );
}

fn assert_html_security_headers(resp: &RawHttpResponse) {
    assert_no_store_headers(resp);
    assert_eq!(
        resp.header("content-security-policy"),
        Some("frame-ancestors 'none'"),
        "CSP frame-ancestors 'none' must be set on HTML response"
    );
    assert_eq!(
        resp.header("x-frame-options"),
        Some("DENY"),
        "X-Frame-Options: DENY must be set on HTML response"
    );
}

fn complete_browser_consent(
    authorize_url: &str,
    identifier: &str,
    password: &str,
    decision: &str,
) -> RawHttpResponse {
    let get_resp = http_request("GET", authorize_url, &[], &[]);
    assert_eq!(get_resp.status, 200, "GET /oauth/authorize must return 200");
    assert_html_security_headers(&get_resp);
    let step1_html = String::from_utf8(get_resp.body).expect("utf8 html");
    let client_id = extract_hidden_input(&step1_html, "client_id");
    let request_uri = extract_hidden_input(&step1_html, "request_uri");
    let step1_csrf = extract_hidden_input(&step1_html, "csrf_token");

    let mut post_url = Url::parse(authorize_url).expect("authorize URL");
    post_url.set_query(None);
    let signin_body = form_encode(&[
        ("client_id", &client_id),
        ("request_uri", &request_uri),
        ("csrf_token", &step1_csrf),
        ("identifier", identifier),
        ("password", password),
        ("decision", "signin"),
    ]);
    let signin_resp = http_request(
        "POST",
        post_url.as_str(),
        &[("content-type", "application/x-www-form-urlencoded")],
        &signin_body,
    );
    assert_html_security_headers(&signin_resp);
    if signin_resp.status != 200 {
        return signin_resp;
    }
    let cookie = extract_consent_cookie_pair(&signin_resp);
    let step2_html = String::from_utf8(signin_resp.body).expect("utf8 step2 html");
    let step2_csrf = extract_hidden_input(&step2_html, "csrf_token");
    assert_ne!(
        step2_csrf, step1_csrf,
        "csrf_token must rotate on transition to consent"
    );

    let step2_body = form_encode(&[
        ("client_id", &client_id),
        ("request_uri", &request_uri),
        ("csrf_token", &step2_csrf),
        ("decision", decision),
    ]);
    let step2_resp = http_request(
        "POST",
        post_url.as_str(),
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &cookie),
        ],
        &step2_body,
    );
    assert_no_store_headers(&step2_resp);
    step2_resp
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn u256_from_be(bytes: &[u8; 32]) -> [u64; 4] {
    let mut limbs = [0u64; 4];
    for (i, chunk) in bytes.as_chunks::<8>().0.iter().rev().enumerate() {
        limbs[i] = u64::from_be_bytes(*chunk);
    }
    limbs
}

fn u256_to_be(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, &limb) in limbs.iter().rev().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn u256_cmp(a: &[u64; 4], b: &[u64; 4]) -> std::cmp::Ordering {
    for i in (0..4).rev() {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

fn fp_sub_raw(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow = 0u128;
    for i in 0..4 {
        let ai = u128::from(a[i]);
        let bi = u128::from(b[i]) + borrow;
        if ai >= bi {
            out[i] = (ai - bi) as u64;
            borrow = 0;
        } else {
            out[i] = ((1u128 << 64) + ai - bi) as u64;
            borrow = 1;
        }
    }
    out
}

fn fp_add(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = u128::from(a[i]) + u128::from(b[i]) + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    if carry != 0 || u256_cmp(&out, &P256_PRIME) != std::cmp::Ordering::Less {
        fp_sub_raw(out, P256_PRIME)
    } else {
        out
    }
}

fn fp_sub(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    if u256_cmp(&a, &b) != std::cmp::Ordering::Less {
        fp_sub_raw(a, b)
    } else {
        fp_add(a, fp_sub_raw(P256_PRIME, b))
    }
}

fn fp_mul(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut acc = [0u64; 4];
    for limb in (0..4).rev() {
        for bit in (0..64).rev() {
            acc = fp_add(acc, acc);
            if ((b[limb] >> bit) & 1) == 1 {
                acc = fp_add(acc, a);
            }
        }
    }
    acc
}

fn decompress_p256(compressed: &[u8; 33]) -> ([u8; 32], [u8; 32]) {
    let mut x_bytes = [0u8; 32];
    x_bytes.copy_from_slice(&compressed[1..33]);
    let x = u256_from_be(&x_bytes);
    let rhs = fp_add(
        fp_sub(fp_mul(fp_mul(x, x), x), fp_add(fp_add(x, x), x)),
        P256_CURVE_B,
    );
    const EXP: [u64; 4] = [
        0x0000_0000_0000_0000,
        0x0000_0000_4000_0000,
        0x4000_0000_0000_0000,
        0x3fff_ffff_c000_0000,
    ];
    let mut y = [1u64, 0, 0, 0];
    let mut base = rhs;
    for limb in EXP {
        for bit in 0..64 {
            if ((limb >> bit) & 1) == 1 {
                y = fp_mul(y, base);
            }
            base = fp_mul(base, base);
        }
    }
    if ((compressed[0] & 1) == 1) != ((y[0] & 1) == 1) {
        y = fp_sub(P256_PRIME, y);
    }
    (x_bytes, u256_to_be(&y))
}

#[allow(clippy::too_many_arguments)]
fn sign_dpop_jwt(
    secret: &neco_p256::SecretKey,
    htm: &str,
    htu: &str,
    iat: u64,
    jti: &str,
    nonce: Option<&str>,
    ath: Option<&str>,
    force_high_s: bool,
) -> String {
    let (x, y) = decompress_p256(&secret.public_key().unwrap().to_sec1_bytes());
    let header = json!({
        "typ": "dpop+jwt",
        "alg": "ES256",
        "jwk": {
            "kty": "EC",
            "crv": "P-256",
            "x": neco_base64::encode_url(&x),
            "y": neco_base64::encode_url(&y),
        }
    });
    let mut claims = json!({
        "htm": htm,
        "htu": htu,
        "iat": iat,
        "jti": jti,
    });
    if let Some(n) = nonce {
        claims["nonce"] = json!(n);
    }
    if let Some(a) = ath {
        claims["ath"] = json!(a);
    }
    let h = neco_base64::encode_url(&serde_json::to_vec(&header).unwrap());
    let c = neco_base64::encode_url(&serde_json::to_vec(&claims).unwrap());
    let input = format!("{h}.{c}");
    let digest = neco_sha2::Sha256::digest(input.as_bytes()).unwrap();
    let mut sig = secret.sign_ecdsa_prehash(digest).unwrap().to_bytes();
    if force_high_s {
        sig = neco_atproto_identity::test_support::into_high_s(
            &sig,
            &neco_atproto_identity::test_support::P256_ORDER,
        );
    }
    format!("{input}.{}", neco_base64::encode_url(&sig))
}

fn sha256_b64url(bytes: &[u8]) -> String {
    let digest = neco_sha2::Sha256::digest(bytes).unwrap();
    neco_base64::encode_url(&digest)
}

fn start_memory_pds() -> RunningLocalPds {
    let pds = LocalPdsRuntime::start(
        LocalPdsLaunch {
            bind: "127.0.0.1:0".parse().unwrap(),
            storage: LocalPdsStorage::Memory,
        },
        neco_atproto_pds::stderr_connection_failure_sink(),
    )
    .expect("start local memory PDS");
    wait_ready(pds.endpoint());
    pds
}

fn stop_pds(pds: RunningLocalPds) {
    pds.stop_handle().request_stop().expect("request stop");
    pds.join().expect("join PDS");
}

#[test]
fn public_client_e2e_interop_begin_complete_resource_refresh_and_revoke() {
    let pds = start_memory_pds();
    let endpoint = pds.endpoint().to_owned();
    let (did, _bearer_jwt) = create_account(&endpoint, "alice.test", "alice-secret-pw");

    let mut http = dev_http_client();
    let mut store = MemoryOAuthStore::default();
    let client = OAuthClient::loopback(
        neco_atproto::HttpUrl::parse("http://127.0.0.1:9101/callback").unwrap(),
        vec!["atproto".into(), "transition:generic".into()],
    )
    .unwrap();
    let subject = build_login_subject(&endpoint, &did, "alice.test");

    let authorization = oauth_begin(
        &mut http,
        &mut store,
        subject,
        client,
        OAuthExecutionControl::default(),
    )
    .expect("oauth_begin must succeed against local PDS");

    let consent = complete_browser_consent(
        authorization.authorization_url.as_str(),
        "alice.test",
        "alice-secret-pw",
        "approve",
    );
    assert_eq!(consent.status, 303, "approve must redirect with 303");
    let location = consent.header("location").expect("Location header");
    let callback_url = Url::parse(location).expect("callback URL");
    let callback_query = callback_url.query().expect("callback query");

    let session = oauth_complete(
        &mut http,
        &mut store,
        &authorization.pending,
        callback_query,
        OAuthExecutionControl::default(),
    )
    .expect("oauth_complete must succeed");
    assert_eq!(session.binding().did().as_str(), did);

    let create_body = serde_json::to_vec(&json!({
        "repo": did,
        "collection": "app.bsky.feed.post",
        "record": {
            "$type": "app.bsky.feed.post",
            "text": "hello via DPoP OAuth",
            "createdAt": "2026-12-05T17:00:00Z"
        }
    }))
    .unwrap();
    let create_req = OAuthResourceRequest::new(
        OAuthNetwork::Development,
        "POST",
        neco_atproto::HttpUrl::parse(&format!("{endpoint}/xrpc/com.atproto.repo.createRecord"))
            .unwrap(),
        vec![("content-type".into(), "application/json".into())],
        create_body,
    )
    .unwrap();
    let create_resp = oauth_resource(
        &mut http,
        &mut store,
        create_req,
        OAuthExecutionControl::default(),
    )
    .expect("DPoP createRecord must succeed");
    assert_eq!(
        create_resp.status,
        200,
        "createRecord body={}",
        String::from_utf8_lossy(&create_resp.body)
    );
    assert!(
        create_resp
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("dpop-nonce")),
        "successful DPoP XRPC response must include DPoP-Nonce"
    );

    let invalid_body = serde_json::to_vec(&json!({
        "repo": did,
        "collection": "app.bsky.feed.post",
        "record": {}
    }))
    .unwrap();
    let invalid_req = OAuthResourceRequest::new(
        OAuthNetwork::Development,
        "POST",
        neco_atproto::HttpUrl::parse(&format!("{endpoint}/xrpc/com.atproto.repo.createRecord"))
            .unwrap(),
        vec![("content-type".into(), "application/json".into())],
        invalid_body,
    )
    .unwrap();
    let invalid_resp = oauth_resource(
        &mut http,
        &mut store,
        invalid_req,
        OAuthExecutionControl::default(),
    )
    .expect("XRPC business error must still return DPoP-Nonce");
    assert_eq!(invalid_resp.status, 400);
    assert!(invalid_resp
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("dpop-nonce")));

    let refreshed = oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default())
        .expect("oauth_refresh must rotate tokens")
        .accepted()
        .expect("oauth_refresh must accept");
    assert_eq!(refreshed.binding().did().as_str(), did);

    let after_refresh_req = OAuthResourceRequest::new(
        OAuthNetwork::Development,
        "GET",
        neco_atproto::HttpUrl::parse(&format!("{endpoint}/xrpc/com.atproto.server.getSession"))
            .unwrap(),
        vec![],
        vec![],
    )
    .unwrap();
    let after_refresh_resp = oauth_resource(
        &mut http,
        &mut store,
        after_refresh_req,
        OAuthExecutionControl::default(),
    )
    .expect("DPoP getSession after refresh must succeed");
    assert_eq!(after_refresh_resp.status, 200);

    let access_token = extract_access_token(&refreshed);
    let revoke_resp = http_request(
        "POST",
        &format!("{endpoint}/oauth/revoke"),
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[("token", &access_token)]),
    );
    assert_eq!(revoke_resp.status, 200);
    assert_no_store_headers(&revoke_resp);
    assert!(revoke_resp.header("dpop-nonce").is_some());

    let after_revoke_req = OAuthResourceRequest::new(
        OAuthNetwork::Development,
        "GET",
        neco_atproto::HttpUrl::parse(&format!("{endpoint}/xrpc/com.atproto.server.getSession"))
            .unwrap(),
        vec![],
        vec![],
    )
    .unwrap();
    let after_revoke_resp = oauth_resource(
        &mut http,
        &mut store,
        after_revoke_req,
        OAuthExecutionControl::default(),
    )
    .expect("revoked token returns 401 with DPoP-Nonce");
    assert_eq!(after_revoke_resp.status, 401);
    assert!(after_revoke_resp
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("dpop-nonce")));

    stop_pds(pds);
}

#[test]
fn high_s_signature_and_security_invariants_are_enforced_over_http() {
    let pds = start_memory_pds();
    let endpoint = pds.endpoint().to_owned();
    let (_did, _bearer_jwt) = create_account(&endpoint, "bob.test", "bob-secret-pw");

    let secret = neco_p256::SecretKey::generate().unwrap();
    let other_secret = neco_p256::SecretKey::generate().unwrap();
    let now = current_unix_secs();
    let par_url = format!("{endpoint}/oauth/par");
    let token_url = format!("{endpoint}/oauth/token");
    let redirect_uri = "http://127.0.0.1:9102/callback";
    let client_id =
        "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9102%2Fcallback&scope=atproto";
    let verifier = "verifier-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let challenge = sha256_b64url(verifier.as_bytes());

    let par_body = form_encode(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", "atproto"),
        ("state", "st-1"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);

    let first_proof = sign_dpop_jwt(&secret, "POST", &par_url, now, "jti-1", None, None, true);
    let challenge_resp = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &first_proof),
        ],
        &par_body,
    );
    assert_eq!(challenge_resp.status, 400);
    assert_eq!(challenge_resp.json()["error"], "use_dpop_nonce");
    let nonce = challenge_resp
        .header("dpop-nonce")
        .expect("DPoP-Nonce on challenge")
        .to_owned();

    let high_s_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &par_url,
        now,
        "jti-high-s",
        Some(&nonce),
        None,
        true,
    );
    let par_resp = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &high_s_proof),
        ],
        &par_body,
    );
    assert_eq!(par_resp.status, 201, "High-S ES256 DPoP proof must succeed");
    let nonce2 = par_resp
        .header("dpop-nonce")
        .expect("DPoP-Nonce on PAR 201")
        .to_owned();
    let request_uri = par_resp.json()["request_uri"].as_str().unwrap().to_owned();

    let replay_resp = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &high_s_proof),
        ],
        &par_body,
    );
    assert_eq!(replay_resp.status, 400);
    assert_eq!(replay_resp.json()["error"], "invalid_dpop_proof");
    assert!(replay_resp.header("dpop-nonce").is_some());

    let pkjwt_body = form_encode(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", "atproto"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        (
            "client_assertion_type",
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        ),
        ("client_assertion", "fake.jwt.assertion"),
    ]);
    let pkjwt_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &par_url,
        now,
        "jti-pkjwt",
        Some(&nonce2),
        None,
        false,
    );
    let pkjwt_resp = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &pkjwt_proof),
        ],
        &pkjwt_body,
    );
    assert_eq!(pkjwt_resp.status, 400);
    assert_eq!(pkjwt_resp.json()["error"], "invalid_client");
    assert!(pkjwt_resp.header("dpop-nonce").is_some());

    let https_client_body = form_encode(&[
        ("response_type", "code"),
        ("client_id", "https://client.example/client-metadata.json"),
        ("redirect_uri", redirect_uri),
        ("scope", "atproto"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    let https_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &par_url,
        now,
        "jti-https-client",
        Some(&nonce2),
        None,
        false,
    );
    let https_resp = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &https_proof),
        ],
        &https_client_body,
    );
    assert_eq!(https_resp.status, 400);
    assert_eq!(https_resp.json()["error"], "invalid_client");
    assert!(https_resp.header("dpop-nonce").is_some());

    let wrong_htm_proof = sign_dpop_jwt(
        &secret,
        "GET",
        &par_url,
        now,
        "jti-wrong-htm",
        Some(&nonce2),
        None,
        false,
    );
    let wrong_htm_resp = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &wrong_htm_proof),
        ],
        &par_body,
    );
    assert_eq!(wrong_htm_resp.status, 400);
    assert_eq!(wrong_htm_resp.json()["error"], "invalid_dpop_proof");

    let wrong_htu_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &format!("{endpoint}/oauth/other"),
        now,
        "jti-wrong-htu",
        Some(&nonce2),
        None,
        false,
    );
    let wrong_htu_resp = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &wrong_htu_proof),
        ],
        &par_body,
    );
    assert_eq!(wrong_htu_resp.status, 400);
    assert_eq!(wrong_htu_resp.json()["error"], "invalid_dpop_proof");

    let stale_iat_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &par_url,
        now - 1000,
        "jti-stale-iat",
        Some(&nonce2),
        None,
        false,
    );
    let stale_iat_resp = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &stale_iat_proof),
        ],
        &par_body,
    );
    assert_eq!(stale_iat_resp.status, 400);
    assert_eq!(stale_iat_resp.json()["error"], "invalid_dpop_proof");

    let mut wrong_client_auth_url = Url::parse(&format!("{endpoint}/oauth/authorize")).unwrap();
    let other_client_id =
        "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9199%2Fcallback&scope=atproto";
    wrong_client_auth_url
        .query_pairs_mut()
        .append_pair("client_id", other_client_id)
        .append_pair("request_uri", &request_uri);
    let wrong_client_auth_resp = http_request("GET", wrong_client_auth_url.as_str(), &[], &[]);
    assert_eq!(wrong_client_auth_resp.status, 400);
    assert_eq!(wrong_client_auth_resp.json()["error"], "invalid_request");

    let mut auth_url = Url::parse(&format!("{endpoint}/oauth/authorize")).unwrap();
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("request_uri", &request_uri);

    let wrong_pw =
        complete_browser_consent(auth_url.as_str(), "bob.test", "wrong-password", "approve");
    assert_eq!(wrong_pw.status, 401);

    let csrf_bad_body = form_encode(&[
        ("client_id", client_id),
        ("request_uri", &request_uri),
        ("csrf_token", "invalid-csrf-token"),
        ("identifier", "bob.test"),
        ("password", "bob-secret-pw"),
        ("decision", "approve"),
    ]);
    let csrf_bad = http_request(
        "POST",
        &format!("{endpoint}/oauth/authorize"),
        &[("content-type", "application/x-www-form-urlencoded")],
        &csrf_bad_body,
    );
    assert_eq!(csrf_bad.status, 400);
    assert_eq!(csrf_bad.json()["error"], "invalid_request");

    let deny_resp =
        complete_browser_consent(auth_url.as_str(), "bob.test", "bob-secret-pw", "deny");
    assert_eq!(deny_resp.status, 303);
    let deny_loc = Url::parse(deny_resp.header("location").unwrap()).unwrap();
    let deny_pairs: BTreeMap<String, String> = deny_loc
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(
        deny_pairs.get("error").map(String::as_str),
        Some("access_denied")
    );
    assert_eq!(deny_pairs.get("state").map(String::as_str), Some("st-1"));
    assert_eq!(
        deny_pairs.get("iss").map(String::as_str),
        Some(endpoint.as_str())
    );

    let par_proof_2 = sign_dpop_jwt(
        &secret,
        "POST",
        &par_url,
        now,
        "jti-par-2",
        Some(&nonce2),
        None,
        false,
    );
    let par_resp_2 = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &par_proof_2),
        ],
        &par_body,
    );
    assert_eq!(par_resp_2.status, 201);
    let nonce3 = par_resp_2.header("dpop-nonce").unwrap().to_owned();
    let req_uri_2 = par_resp_2.json()["request_uri"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut auth_url_2 = Url::parse(&format!("{endpoint}/oauth/authorize")).unwrap();
    auth_url_2
        .query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("request_uri", &req_uri_2);
    let approve_resp =
        complete_browser_consent(auth_url_2.as_str(), "bob.test", "bob-secret-pw", "approve");
    assert_eq!(approve_resp.status, 303);
    let approve_loc = Url::parse(approve_resp.header("location").unwrap()).unwrap();
    let code = approve_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    let wrong_key_tok_proof = sign_dpop_jwt(
        &other_secret,
        "POST",
        &token_url,
        now,
        "jti-tok-wrong-key",
        Some(&nonce3),
        None,
        false,
    );
    let tok_body = form_encode(&[
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code", &code),
        ("code_verifier", verifier),
    ]);
    let wrong_key_tok = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &wrong_key_tok_proof),
        ],
        &tok_body,
    );
    assert_eq!(wrong_key_tok.status, 400);
    assert_eq!(wrong_key_tok.json()["error"], "invalid_grant");

    let par_proof_3 = sign_dpop_jwt(
        &secret,
        "POST",
        &par_url,
        now,
        "jti-par-3",
        Some(&nonce3),
        None,
        false,
    );
    let par_resp_3 = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &par_proof_3),
        ],
        &par_body,
    );
    let nonce4 = par_resp_3.header("dpop-nonce").unwrap().to_owned();
    let req_uri_3 = par_resp_3.json()["request_uri"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut auth_url_3 = Url::parse(&format!("{endpoint}/oauth/authorize")).unwrap();
    auth_url_3
        .query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("request_uri", &req_uri_3);
    let approve_3 =
        complete_browser_consent(auth_url_3.as_str(), "bob.test", "bob-secret-pw", "approve");
    let code_3 = Url::parse(approve_3.header("location").unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    let bad_pkce_body = form_encode(&[
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code", &code_3),
        (
            "code_verifier",
            "wrong-verifier-0123456789abcdefghijklmnopqrstuvwxyzABCDEF",
        ),
    ]);
    let bad_pkce_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &token_url,
        now,
        "jti-bad-pkce",
        Some(&nonce4),
        None,
        false,
    );
    let bad_pkce_resp = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &bad_pkce_proof),
        ],
        &bad_pkce_body,
    );
    assert_eq!(bad_pkce_resp.status, 400);
    assert_eq!(bad_pkce_resp.json()["error"], "invalid_grant");

    let par_proof_4 = sign_dpop_jwt(
        &secret,
        "POST",
        &par_url,
        now,
        "jti-par-4",
        Some(&nonce4),
        None,
        false,
    );
    let par_resp_4 = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &par_proof_4),
        ],
        &par_body,
    );
    let nonce5 = par_resp_4.header("dpop-nonce").unwrap().to_owned();
    let req_uri_4 = par_resp_4.json()["request_uri"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut auth_url_4 = Url::parse(&format!("{endpoint}/oauth/authorize")).unwrap();
    auth_url_4
        .query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("request_uri", &req_uri_4);
    let approve_4 =
        complete_browser_consent(auth_url_4.as_str(), "bob.test", "bob-secret-pw", "approve");
    let code_4 = Url::parse(approve_4.header("location").unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();

    let good_tok_body = form_encode(&[
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code", &code_4),
        ("code_verifier", verifier),
    ]);
    let good_tok_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &token_url,
        now,
        "jti-good-tok",
        Some(&nonce5),
        None,
        false,
    );
    let good_tok_resp = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &good_tok_proof),
        ],
        &good_tok_body,
    );
    assert_eq!(good_tok_resp.status, 200);
    let access_token = good_tok_resp.json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let refresh_token = good_tok_resp.json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let nonce6 = good_tok_resp.header("dpop-nonce").unwrap().to_owned();

    let reuse_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &token_url,
        now,
        "jti-reuse-code",
        Some(&nonce6),
        None,
        false,
    );
    let reuse_resp = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &reuse_proof),
        ],
        &good_tok_body,
    );
    assert_eq!(reuse_resp.status, 400);
    assert_eq!(reuse_resp.json()["error"], "invalid_grant");

    let session_url = format!("{endpoint}/xrpc/com.atproto.server.getSession");
    let ath = sha256_b64url(access_token.as_bytes());
    let rs_no_nonce = sign_dpop_jwt(
        &secret,
        "GET",
        &session_url,
        now,
        "jti-rs-0",
        None,
        Some(&ath),
        false,
    );
    let rs_challenge = http_request(
        "GET",
        &session_url,
        &[
            ("authorization", &format!("DPoP {access_token}")),
            ("dpop", &rs_no_nonce),
        ],
        &[],
    );
    assert_eq!(rs_challenge.status, 401);
    assert_eq!(
        rs_challenge.header("www-authenticate"),
        Some("DPoP error=\"use_dpop_nonce\"")
    );
    let rs_nonce = rs_challenge.header("dpop-nonce").unwrap().to_owned();

    let bad_ath_proof = sign_dpop_jwt(
        &secret,
        "GET",
        &session_url,
        now,
        "jti-bad-ath",
        Some(&rs_nonce),
        Some("tampered-ath-value"),
        false,
    );
    let bad_ath_resp = http_request(
        "GET",
        &session_url,
        &[
            ("authorization", &format!("DPoP {access_token}")),
            ("dpop", &bad_ath_proof),
        ],
        &[],
    );
    assert_eq!(bad_ath_resp.status, 401);
    assert!(bad_ath_resp.header("dpop-nonce").is_some());

    let wrong_rs_key = sign_dpop_jwt(
        &other_secret,
        "GET",
        &session_url,
        now,
        "jti-rs-wrong-key",
        Some(&rs_nonce),
        Some(&ath),
        false,
    );
    let wrong_rs_resp = http_request(
        "GET",
        &session_url,
        &[
            ("authorization", &format!("DPoP {access_token}")),
            ("dpop", &wrong_rs_key),
        ],
        &[],
    );
    assert_eq!(wrong_rs_resp.status, 401);
    assert!(wrong_rs_resp.header("dpop-nonce").is_some());

    let refresh_route_url = format!("{endpoint}/xrpc/com.atproto.server.refreshSession");
    let refresh_route_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &refresh_route_url,
        now,
        "jti-refresh-route",
        Some(&rs_nonce),
        Some(&ath),
        false,
    );
    let refresh_route_resp = http_request(
        "POST",
        &refresh_route_url,
        &[
            ("authorization", &format!("DPoP {access_token}")),
            ("dpop", &refresh_route_proof),
        ],
        &[],
    );
    assert_eq!(
        refresh_route_resp.status, 401,
        "XrpcRouteAuth::Refresh must reject DPoP access tokens"
    );
    assert!(refresh_route_resp.header("dpop-nonce").is_some());

    let par_proof_5 = sign_dpop_jwt(
        &secret,
        "POST",
        &par_url,
        now,
        "jti-par-5",
        Some(&nonce6),
        None,
        false,
    );
    let par_resp_5 = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &par_proof_5),
        ],
        &par_body,
    );
    assert_eq!(par_resp_5.status, 201);
    let nonce_m1 = par_resp_5.header("dpop-nonce").unwrap().to_owned();
    let req_uri_5 = par_resp_5.json()["request_uri"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut auth_url_5 = Url::parse(&format!("{endpoint}/oauth/authorize")).unwrap();
    auth_url_5
        .query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("request_uri", &req_uri_5);
    let approve_5 =
        complete_browser_consent(auth_url_5.as_str(), "bob.test", "bob-secret-pw", "approve");
    let code_5 = Url::parse(approve_5.header("location").unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let wrong_cid_tok_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &token_url,
        now,
        "jti-tok-wrong-cid",
        Some(&nonce_m1),
        None,
        false,
    );
    let wrong_cid_tok_resp = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &wrong_cid_tok_proof),
        ],
        &form_encode(&[
            ("grant_type", "authorization_code"),
            ("client_id", other_client_id),
            ("redirect_uri", redirect_uri),
            ("code", &code_5),
            ("code_verifier", verifier),
        ]),
    );
    assert_eq!(wrong_cid_tok_resp.status, 400);
    assert_eq!(wrong_cid_tok_resp.json()["error"], "invalid_grant");
    assert!(wrong_cid_tok_resp.header("dpop-nonce").is_some());
    let nonce_m2 = wrong_cid_tok_resp.header("dpop-nonce").unwrap().to_owned();

    let par_proof_6 = sign_dpop_jwt(
        &secret,
        "POST",
        &par_url,
        now,
        "jti-par-6",
        Some(&nonce_m2),
        None,
        false,
    );
    let par_resp_6 = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &par_proof_6),
        ],
        &par_body,
    );
    assert_eq!(par_resp_6.status, 201);
    let nonce_m3 = par_resp_6.header("dpop-nonce").unwrap().to_owned();
    let req_uri_6 = par_resp_6.json()["request_uri"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut auth_url_6 = Url::parse(&format!("{endpoint}/oauth/authorize")).unwrap();
    auth_url_6
        .query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("request_uri", &req_uri_6);
    let approve_6 =
        complete_browser_consent(auth_url_6.as_str(), "bob.test", "bob-secret-pw", "approve");
    let code_6 = Url::parse(approve_6.header("location").unwrap())
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let wrong_redir_tok_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &token_url,
        now,
        "jti-tok-wrong-redir",
        Some(&nonce_m3),
        None,
        false,
    );
    let wrong_redir_tok_resp = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &wrong_redir_tok_proof),
        ],
        &form_encode(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("redirect_uri", "http://127.0.0.1:9199/callback"),
            ("code", &code_6),
            ("code_verifier", verifier),
        ]),
    );
    assert_eq!(wrong_redir_tok_resp.status, 400);
    assert_eq!(wrong_redir_tok_resp.json()["error"], "invalid_grant");
    assert!(wrong_redir_tok_resp.header("dpop-nonce").is_some());
    let nonce_m4 = wrong_redir_tok_resp
        .header("dpop-nonce")
        .unwrap()
        .to_owned();

    let wrong_cid_ref_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &token_url,
        now,
        "jti-ref-wrong-cid",
        Some(&nonce_m4),
        None,
        false,
    );
    let wrong_cid_ref_resp = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &wrong_cid_ref_proof),
        ],
        &form_encode(&[
            ("grant_type", "refresh_token"),
            ("client_id", other_client_id),
            ("refresh_token", &refresh_token),
        ]),
    );
    assert_eq!(wrong_cid_ref_resp.status, 400);
    assert_eq!(wrong_cid_ref_resp.json()["error"], "invalid_grant");
    assert!(wrong_cid_ref_resp.header("dpop-nonce").is_some());
    let nonce_m5 = wrong_cid_ref_resp.header("dpop-nonce").unwrap().to_owned();

    let wrong_jkt_ref_proof = sign_dpop_jwt(
        &other_secret,
        "POST",
        &token_url,
        now,
        "jti-ref-wrong-jkt",
        Some(&nonce_m5),
        None,
        false,
    );
    let wrong_jkt_ref_resp = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &wrong_jkt_ref_proof),
        ],
        &form_encode(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", &refresh_token),
        ]),
    );
    assert_eq!(wrong_jkt_ref_resp.status, 400);
    assert_eq!(wrong_jkt_ref_resp.json()["error"], "invalid_grant");
    assert!(wrong_jkt_ref_resp.header("dpop-nonce").is_some());

    let revoke_resp = http_request(
        "POST",
        &format!("{endpoint}/oauth/revoke"),
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[("token", &refresh_token)]),
    );
    assert_eq!(revoke_resp.status, 200);
    let nonce7 = revoke_resp.header("dpop-nonce").unwrap().to_owned();

    let revoked_ref_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &token_url,
        now,
        "jti-revoked-ref",
        Some(&nonce7),
        None,
        false,
    );
    let revoked_ref_resp = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &revoked_ref_proof),
        ],
        &form_encode(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", &refresh_token),
        ]),
    );
    assert_eq!(revoked_ref_resp.status, 400);
    assert_eq!(revoked_ref_resp.json()["error"], "invalid_grant");
    assert!(revoked_ref_resp.header("dpop-nonce").is_some());

    stop_pds(pds);
}

#[test]
fn redb_file_storage_restores_tokens_revocations_and_jti_replay_across_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let free_port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let bind: SocketAddr = format!("127.0.0.1:{free_port}").parse().unwrap();

    let pds = LocalPdsRuntime::start(
        LocalPdsLaunch {
            bind,
            storage: LocalPdsStorage::File(dir.path().to_path_buf()),
        },
        neco_atproto_pds::stderr_connection_failure_sink(),
    )
    .expect("start file PDS");
    wait_ready(pds.endpoint());
    let endpoint = pds.endpoint().to_owned();
    let (did, _jwt) = create_account(&endpoint, "persist.test", "persist-secret-pw");

    let mut http = dev_http_client();
    let mut store = MemoryOAuthStore::default();
    let client = OAuthClient::loopback(
        neco_atproto::HttpUrl::parse("http://127.0.0.1:9103/callback").unwrap(),
        vec!["atproto".into()],
    )
    .unwrap();
    let subject = build_login_subject(&endpoint, &did, "persist.test");
    let auth = oauth_begin(
        &mut http,
        &mut store,
        subject.clone(),
        client.clone(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let consent = complete_browser_consent(
        auth.authorization_url.as_str(),
        "persist.test",
        "persist-secret-pw",
        "approve",
    );
    let cb = Url::parse(consent.header("location").unwrap()).unwrap();
    let _session = oauth_complete(
        &mut http,
        &mut store,
        &auth.pending,
        cb.query().unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();

    let secret = neco_p256::SecretKey::generate().unwrap();
    let now = current_unix_secs();
    let par_url = format!("{endpoint}/oauth/par");
    let par_body = form_encode(&[
        ("response_type", "code"),
        (
            "client_id",
            "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9104%2Fcb&scope=atproto",
        ),
        ("redirect_uri", "http://127.0.0.1:9104/cb"),
        ("scope", "atproto"),
        (
            "code_challenge",
            &sha256_b64url(b"verifier-0123456789abcdefghijklmnopqrstuvwxyzABCDEF"),
        ),
        ("code_challenge_method", "S256"),
    ]);
    let p0 = sign_dpop_jwt(
        &secret, "POST", &par_url, now, "jti-init", None, None, false,
    );
    let c0 = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &p0),
        ],
        &par_body,
    );
    let nonce_before = c0.header("dpop-nonce").unwrap().to_owned();
    let persisted_jti_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &par_url,
        now,
        "jti-must-survive-restart",
        Some(&nonce_before),
        None,
        false,
    );
    let par_ok = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &persisted_jti_proof),
        ],
        &par_body,
    );
    assert_eq!(par_ok.status, 201);

    let mut revoked_store = MemoryOAuthStore::default();
    let revoked_auth = oauth_begin(
        &mut http,
        &mut revoked_store,
        subject,
        client,
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let revoked_consent = complete_browser_consent(
        revoked_auth.authorization_url.as_str(),
        "persist.test",
        "persist-secret-pw",
        "approve",
    );
    let revoked_cb = Url::parse(revoked_consent.header("location").unwrap()).unwrap();
    let revoked_session = oauth_complete(
        &mut http,
        &mut revoked_store,
        &revoked_auth.pending,
        revoked_cb.query().unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let revoked_access = extract_access_token(&revoked_session);
    let rev = http_request(
        "POST",
        &format!("{endpoint}/oauth/revoke"),
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[("token", &revoked_access)]),
    );
    assert_eq!(rev.status, 200);

    stop_pds(pds);

    let restarted = LocalPdsRuntime::start(
        LocalPdsLaunch {
            bind,
            storage: LocalPdsStorage::File(dir.path().to_path_buf()),
        },
        neco_atproto_pds::stderr_connection_failure_sink(),
    )
    .expect("restart file PDS");
    wait_ready(restarted.endpoint());

    let get_session_req = OAuthResourceRequest::new(
        OAuthNetwork::Development,
        "GET",
        neco_atproto::HttpUrl::parse(&format!("{endpoint}/xrpc/com.atproto.server.getSession"))
            .unwrap(),
        vec![],
        vec![],
    )
    .unwrap();
    let after_restart = oauth_resource(
        &mut http,
        &mut store,
        get_session_req,
        OAuthExecutionControl::default(),
    )
    .expect("DPoP access token must work after redb restart");
    assert_eq!(after_restart.status, 200);

    let refreshed = oauth_refresh(&mut http, &mut store, OAuthExecutionControl::default())
        .expect("refresh_token must work after redb restart")
        .accepted()
        .expect("refresh_token must accept after redb restart");
    assert_eq!(refreshed.binding().did().as_str(), did);

    let revoked_after_restart = oauth_resource(
        &mut http,
        &mut revoked_store,
        OAuthResourceRequest::new(
            OAuthNetwork::Development,
            "GET",
            neco_atproto::HttpUrl::parse(&format!("{endpoint}/xrpc/com.atproto.server.getSession"))
                .unwrap(),
            vec![],
            vec![],
        )
        .unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    assert_eq!(revoked_after_restart.status, 401);

    let jti_replay_after_restart = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &persisted_jti_proof),
        ],
        &par_body,
    );
    assert_eq!(jti_replay_after_restart.status, 400);
    assert_eq!(
        jti_replay_after_restart.json()["error"],
        "invalid_dpop_proof"
    );

    stop_pds(restarted);
}

#[test]
fn orthogonality_revoking_client_a_does_not_affect_client_b_other_user_or_bearer_session() {
    let pds = start_memory_pds();
    let endpoint = pds.endpoint().to_owned();
    let (alice_did, alice_bearer) = create_account(&endpoint, "alice-orth.test", "alice-pw");
    let (bob_did, _bob_bearer) = create_account(&endpoint, "bob-orth.test", "bob-pw");

    let mut http = dev_http_client();
    let alice_subject = build_login_subject(&endpoint, &alice_did, "alice-orth.test");
    let bob_subject = build_login_subject(&endpoint, &bob_did, "bob-orth.test");

    let client_a = OAuthClient::loopback(
        neco_atproto::HttpUrl::parse("http://127.0.0.1:9201/cb").unwrap(),
        vec!["atproto".into()],
    )
    .unwrap();
    let client_b = OAuthClient::loopback(
        neco_atproto::HttpUrl::parse("http://127.0.0.1:9202/cb").unwrap(),
        vec!["atproto".into()],
    )
    .unwrap();

    let mut store_a = MemoryOAuthStore::default();
    let auth_a = oauth_begin(
        &mut http,
        &mut store_a,
        alice_subject.clone(),
        client_a,
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let cb_a = Url::parse(
        complete_browser_consent(
            auth_a.authorization_url.as_str(),
            "alice-orth.test",
            "alice-pw",
            "approve",
        )
        .header("location")
        .unwrap(),
    )
    .unwrap();
    let session_a = oauth_complete(
        &mut http,
        &mut store_a,
        &auth_a.pending,
        cb_a.query().unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();

    let mut store_b = MemoryOAuthStore::default();
    let auth_b = oauth_begin(
        &mut http,
        &mut store_b,
        alice_subject,
        client_b.clone(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let cb_b = Url::parse(
        complete_browser_consent(
            auth_b.authorization_url.as_str(),
            "alice-orth.test",
            "alice-pw",
            "approve",
        )
        .header("location")
        .unwrap(),
    )
    .unwrap();
    let _session_b = oauth_complete(
        &mut http,
        &mut store_b,
        &auth_b.pending,
        cb_b.query().unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();

    let mut store_bob = MemoryOAuthStore::default();
    let auth_bob = oauth_begin(
        &mut http,
        &mut store_bob,
        bob_subject,
        client_b,
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let cb_bob = Url::parse(
        complete_browser_consent(
            auth_bob.authorization_url.as_str(),
            "bob-orth.test",
            "bob-pw",
            "approve",
        )
        .header("location")
        .unwrap(),
    )
    .unwrap();
    let _session_bob = oauth_complete(
        &mut http,
        &mut store_bob,
        &auth_bob.pending,
        cb_bob.query().unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();

    let token_a = extract_access_token(&session_a);
    let revoke_a = http_request(
        "POST",
        &format!("{endpoint}/oauth/revoke"),
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[("token", &token_a)]),
    );
    assert_eq!(revoke_a.status, 200);

    let session_url =
        neco_atproto::HttpUrl::parse(&format!("{endpoint}/xrpc/com.atproto.server.getSession"))
            .unwrap();

    let res_a = oauth_resource(
        &mut http,
        &mut store_a,
        OAuthResourceRequest::new(
            OAuthNetwork::Development,
            "GET",
            session_url.clone(),
            vec![],
            vec![],
        )
        .unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    assert_eq!(res_a.status, 401);

    let res_b = oauth_resource(
        &mut http,
        &mut store_b,
        OAuthResourceRequest::new(
            OAuthNetwork::Development,
            "GET",
            session_url.clone(),
            vec![],
            vec![],
        )
        .unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    assert_eq!(res_b.status, 200);

    let res_bob = oauth_resource(
        &mut http,
        &mut store_bob,
        OAuthResourceRequest::new(
            OAuthNetwork::Development,
            "GET",
            session_url,
            vec![],
            vec![],
        )
        .unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    assert_eq!(res_bob.status, 200);

    let bearer_resp = http_request(
        "GET",
        &format!("{endpoint}/xrpc/com.atproto.server.getSession"),
        &[("authorization", &format!("Bearer {alice_bearer}"))],
        &[],
    );
    assert_eq!(bearer_resp.status, 200);

    stop_pds(pds);
}

fn fetch_as_dpop_nonce(endpoint: &str, secret: &neco_p256::SecretKey, jti: &str) -> String {
    let par_url = format!("{endpoint}/oauth/par");
    let proof = sign_dpop_jwt(
        secret,
        "POST",
        &par_url,
        current_unix_secs(),
        jti,
        None,
        None,
        false,
    );
    let resp = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &proof),
        ],
        &[],
    );
    resp.header("dpop-nonce")
        .expect("dpop-nonce header")
        .to_owned()
}

fn create_par_and_get_csrf(
    endpoint: &str,
    secret: &neco_p256::SecretKey,
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    jti: &str,
) -> (String, String, String) {
    let nonce = fetch_as_dpop_nonce(endpoint, secret, &format!("{jti}-init"));
    let par_url = format!("{endpoint}/oauth/par");
    let par_proof = sign_dpop_jwt(
        secret,
        "POST",
        &par_url,
        current_unix_secs(),
        jti,
        Some(&nonce),
        None,
        false,
    );
    let par_body = form_encode(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", "atproto"),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ]);
    let par_resp = http_request(
        "POST",
        &par_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &par_proof),
        ],
        &par_body,
    );
    assert_eq!(
        par_resp.status,
        201,
        "PAR failed: {}",
        String::from_utf8_lossy(&par_resp.body)
    );
    let request_uri = par_resp.json()["request_uri"]
        .as_str()
        .expect("request_uri")
        .to_owned();
    let next_nonce = par_resp
        .header("dpop-nonce")
        .expect("dpop-nonce")
        .to_owned();

    let mut auth_url = Url::parse(&format!("{endpoint}/oauth/authorize")).unwrap();
    auth_url
        .query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("request_uri", &request_uri);
    let get_resp = http_request("GET", auth_url.as_str(), &[], &[]);
    assert_eq!(get_resp.status, 200);
    let html = String::from_utf8(get_resp.body).unwrap();
    let csrf_token = extract_hidden_input(&html, "csrf_token");
    (request_uri, csrf_token, next_nonce)
}

#[allow(clippy::too_many_arguments)]
fn issue_auth_code_raw(
    endpoint: &str,
    secret: &neco_p256::SecretKey,
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    handle: &str,
    password: &str,
    jti: &str,
) -> (String, String) {
    let (request_uri, step1_csrf, next_nonce) =
        create_par_and_get_csrf(endpoint, secret, client_id, redirect_uri, challenge, jti);
    let signin_body = form_encode(&[
        ("client_id", client_id),
        ("request_uri", &request_uri),
        ("csrf_token", &step1_csrf),
        ("identifier", handle),
        ("password", password),
        ("decision", "signin"),
    ]);
    let signin_resp = http_request(
        "POST",
        &format!("{endpoint}/oauth/authorize"),
        &[("content-type", "application/x-www-form-urlencoded")],
        &signin_body,
    );
    assert_eq!(signin_resp.status, 200);
    let cookie = extract_consent_cookie_pair(&signin_resp);
    let step2_html = String::from_utf8(signin_resp.body).unwrap();
    let step2_csrf = extract_hidden_input(&step2_html, "csrf_token");

    let post_body = form_encode(&[
        ("client_id", client_id),
        ("request_uri", &request_uri),
        ("csrf_token", &step2_csrf),
        ("decision", "approve"),
    ]);
    let post_resp = http_request(
        "POST",
        &format!("{endpoint}/oauth/authorize"),
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &cookie),
        ],
        &post_body,
    );
    assert_eq!(post_resp.status, 303);
    let location = post_resp.header("location").expect("location");
    let code = Url::parse(location)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.into_owned())
        .expect("code param");
    (code, next_nonce)
}

#[test]
fn concurrent_exchange_code_allows_exactly_one_winner() {
    use std::sync::{Arc, Barrier};

    let pds = start_memory_pds();
    let endpoint = pds.endpoint().to_owned();
    let (_did, _bearer) = create_account(&endpoint, "conc-code.test", "conc-pw-1");

    let secret = neco_p256::SecretKey::generate().unwrap();
    let redirect_uri = "http://127.0.0.1:9301/cb";
    let client_id =
        "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9301%2Fcb&scope=atproto";
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let challenge = sha256_b64url(verifier.as_bytes());

    let (code, nonce) = issue_auth_code_raw(
        &endpoint,
        &secret,
        client_id,
        redirect_uri,
        &challenge,
        "conc-code.test",
        "conc-pw-1",
        "jti-conc-code-par",
    );

    let workers = 4usize;
    let barrier = Arc::new(Barrier::new(workers));
    let token_url = format!("{endpoint}/oauth/token");
    let mut handles = Vec::new();
    for idx in 0..workers {
        let proof = sign_dpop_jwt(
            &secret,
            "POST",
            &token_url,
            current_unix_secs(),
            &format!("jti-conc-code-{idx}"),
            Some(&nonce),
            None,
            false,
        );
        let body = form_encode(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("code", &code),
            ("code_verifier", verifier),
        ]);
        let barrier = Arc::clone(&barrier);
        let url = token_url.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            http_request(
                "POST",
                &url,
                &[
                    ("content-type", "application/x-www-form-urlencoded"),
                    ("dpop", &proof),
                ],
                &body,
            )
        }));
    }

    let mut winners = 0usize;
    let mut failures = 0usize;
    for handle in handles {
        let resp = handle.join().unwrap();
        if resp.status == 200 {
            winners += 1;
        } else {
            assert_eq!(resp.status, 400);
            assert_eq!(resp.json()["error"], "invalid_grant");
            failures += 1;
        }
    }
    assert_eq!(winners, 1);
    assert_eq!(failures, workers - 1);

    stop_pds(pds);
}

#[test]
fn concurrent_refresh_token_allows_exactly_one_winner() {
    use std::sync::{Arc, Barrier};

    let pds = start_memory_pds();
    let endpoint = pds.endpoint().to_owned();
    let (_did, _bearer) = create_account(&endpoint, "conc-ref.test", "conc-pw-2");

    let secret = neco_p256::SecretKey::generate().unwrap();
    let redirect_uri = "http://127.0.0.1:9302/cb";
    let client_id =
        "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9302%2Fcb&scope=atproto";
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let challenge = sha256_b64url(verifier.as_bytes());

    let (code, nonce) = issue_auth_code_raw(
        &endpoint,
        &secret,
        client_id,
        redirect_uri,
        &challenge,
        "conc-ref.test",
        "conc-pw-2",
        "jti-conc-ref-par",
    );
    let token_url = format!("{endpoint}/oauth/token");
    let ex_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &token_url,
        current_unix_secs(),
        "jti-conc-ref-ex",
        Some(&nonce),
        None,
        false,
    );
    let ex_body = form_encode(&[
        ("grant_type", "authorization_code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code", &code),
        ("code_verifier", verifier),
    ]);
    let ex_resp = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &ex_proof),
        ],
        &ex_body,
    );
    assert_eq!(ex_resp.status, 200);
    let refresh_token = ex_resp.json()["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();
    let ref_nonce = ex_resp.header("dpop-nonce").expect("dpop-nonce").to_owned();

    let workers = 4usize;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::new();
    for idx in 0..workers {
        let proof = sign_dpop_jwt(
            &secret,
            "POST",
            &token_url,
            current_unix_secs(),
            &format!("jti-conc-ref-{idx}"),
            Some(&ref_nonce),
            None,
            false,
        );
        let body = form_encode(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", &refresh_token),
        ]);
        let barrier = Arc::clone(&barrier);
        let url = token_url.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            http_request(
                "POST",
                &url,
                &[
                    ("content-type", "application/x-www-form-urlencoded"),
                    ("dpop", &proof),
                ],
                &body,
            )
        }));
    }

    let mut winners = 0usize;
    let mut failures = 0usize;
    for handle in handles {
        let resp = handle.join().unwrap();
        if resp.status == 200 {
            winners += 1;
        } else {
            assert_eq!(resp.status, 400);
            assert_eq!(resp.json()["error"], "invalid_grant");
            failures += 1;
        }
    }
    assert_eq!(winners, 1);
    assert_eq!(failures, workers - 1);

    stop_pds(pds);
}

#[test]
fn concurrent_dpop_jti_replay_allows_exactly_one_winner() {
    use std::sync::{Arc, Barrier};

    let pds = start_memory_pds();
    let endpoint = pds.endpoint().to_owned();

    let secret = neco_p256::SecretKey::generate().unwrap();
    let redirect_uri = "http://127.0.0.1:9303/cb";
    let client_id =
        "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9303%2Fcb&scope=atproto";
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let challenge = sha256_b64url(verifier.as_bytes());

    let nonce = fetch_as_dpop_nonce(&endpoint, &secret, "jti-conc-replay-init");
    let par_url = format!("{endpoint}/oauth/par");
    let shared_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &par_url,
        current_unix_secs(),
        "jti-conc-shared-single",
        Some(&nonce),
        None,
        false,
    );
    let par_body = form_encode(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", "atproto"),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);

    let workers = 4usize;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::new();
    for _ in 0..workers {
        let barrier = Arc::clone(&barrier);
        let url = par_url.clone();
        let proof = shared_proof.clone();
        let body = par_body.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            http_request(
                "POST",
                &url,
                &[
                    ("content-type", "application/x-www-form-urlencoded"),
                    ("dpop", &proof),
                ],
                &body,
            )
        }));
    }

    let mut winners = 0usize;
    let mut failures = 0usize;
    for handle in handles {
        let resp = handle.join().unwrap();
        if resp.status == 201 {
            winners += 1;
        } else {
            assert_eq!(resp.status, 400);
            assert_eq!(resp.json()["error"], "invalid_dpop_proof");
            failures += 1;
        }
    }
    assert_eq!(winners, 1);
    assert_eq!(failures, workers - 1);

    stop_pds(pds);
}

#[test]
fn concurrent_authorize_approve_vs_deny_allows_exactly_one_winner() {
    use std::sync::{Arc, Barrier};

    let pds = start_memory_pds();
    let endpoint = pds.endpoint().to_owned();
    let (_did, _bearer) = create_account(&endpoint, "conc-auth.test", "conc-pw-4");

    let secret = neco_p256::SecretKey::generate().unwrap();
    let redirect_uri = "http://127.0.0.1:9304/cb";
    let client_id =
        "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9304%2Fcb&scope=atproto";
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let challenge = sha256_b64url(verifier.as_bytes());

    let (request_uri, step1_csrf, _nonce) = create_par_and_get_csrf(
        &endpoint,
        &secret,
        client_id,
        redirect_uri,
        &challenge,
        "jti-conc-auth-par",
    );
    let auth_url = format!("{endpoint}/oauth/authorize");
    let signin_resp = http_request(
        "POST",
        &auth_url,
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step1_csrf),
            ("identifier", "conc-auth.test"),
            ("password", "conc-pw-4"),
            ("decision", "signin"),
        ]),
    );
    assert_eq!(signin_resp.status, 200);
    let consent_cookie = extract_consent_cookie_pair(&signin_resp);
    let step2_html = String::from_utf8(signin_resp.body).unwrap();
    let step2_csrf = extract_hidden_input(&step2_html, "csrf_token");

    let decisions = ["approve", "deny", "approve", "deny"];
    let barrier = Arc::new(Barrier::new(decisions.len()));
    let mut handles = Vec::new();
    for decision in decisions {
        let body = form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step2_csrf),
            ("decision", decision),
        ]);
        let barrier = Arc::clone(&barrier);
        let url = auth_url.clone();
        let cookie = consent_cookie.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            http_request(
                "POST",
                &url,
                &[
                    ("content-type", "application/x-www-form-urlencoded"),
                    ("cookie", &cookie),
                ],
                &body,
            )
        }));
    }

    let mut winners = 0usize;
    let mut failures = 0usize;
    for handle in handles {
        let resp = handle.join().unwrap();
        if resp.status == 303 {
            winners += 1;
        } else {
            assert_eq!(resp.status, 400);
            assert_eq!(resp.json()["error"], "invalid_request");
            failures += 1;
        }
    }
    assert_eq!(winners, 1);
    assert_eq!(failures, decisions.len() - 1);

    stop_pds(pds);
}

#[test]
#[cfg(feature = "test-fixtures")]
fn account_lifecycle_transitions_revoke_oauth_codes_tokens_and_block_login() {
    use neco_atproto_identity::plc::{SignedPlcOperation, VerifiedPlcState};
    use neco_atproto_pds::api::PdsSigningKey;
    use neco_atproto_pds::plc_directory::PlcDirectoryPort;
    use neco_atproto_pds::signing::FileRepositoryKeyPort;
    use neco_atproto_pds::storage_ports::{
        TABLE_OAUTH_AUTH_CODES, TABLE_OAUTH_PAR_REQUESTS, TABLE_OAUTH_TOKENS,
    };
    use neco_atproto_pds::{EmailTokenDeliveryPort, EmailTokenPurpose, PdsBuilder};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct LifecyclePlc {
        states: Arc<Mutex<BTreeMap<String, VerifiedPlcState>>>,
    }

    impl PlcDirectoryPort for LifecyclePlc {
        fn submit_operation(
            &self,
            did: &Did,
            operation: &SignedPlcOperation,
        ) -> Result<String, IdentityFailure> {
            let mut guard = self.states.lock().unwrap();
            let next = match guard.get(did.as_str()) {
                None => VerifiedPlcState::from_genesis(operation)?,
                Some(current) => current.apply(operation)?,
            };
            let cid = next.cid().as_str().to_owned();
            guard.insert(did.as_str().to_owned(), next);
            Ok(cid)
        }

        fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
            self.states
                .lock()
                .unwrap()
                .get(did.as_str())
                .cloned()
                .ok_or_else(|| {
                    IdentityFailure::new(
                        IdentityFailureKind::DidNotFound,
                        "current_state",
                        did.as_str(),
                        "lifecycle-plc",
                        "not found",
                    )
                })
        }

        fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure> {
            Ok(self
                .states
                .lock()
                .unwrap()
                .get(did.as_str())
                .map(|state| {
                    let order = state.directory_assumption().operation_order();
                    if order.is_empty() {
                        vec![state.cid().as_str().to_owned()]
                    } else {
                        order.iter().map(|cid| cid.as_str().to_owned()).collect()
                    }
                })
                .unwrap_or_default())
        }
    }

    impl IdentityTransport for LifecyclePlc {
        fn resolve_handle(
            &mut self,
            handle: &neco_atproto_core::Handle,
        ) -> Result<ResolutionObservation, IdentityFailure> {
            Err(IdentityFailure::new(
                IdentityFailureKind::HandleNotFound,
                "resolve_handle",
                handle.as_str(),
                "lifecycle-plc",
                "unused",
            ))
        }

        fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
            let doc = self.current_state(did)?.document()?;
            let encoded = necoherence::semantic_codegen_runtime::encode_json(doc.raw()).unwrap();
            Ok(ResolutionObservation::new(
                "resolve_did",
                "lifecycle-plc",
                encoded.into_bytes(),
                SourceKind::Plc,
            ))
        }
    }

    #[derive(Default)]
    struct CapturingEmailDelivery {
        tokens: Mutex<Vec<String>>,
    }

    impl EmailTokenDeliveryPort for CapturingEmailDelivery {
        fn deliver(
            &self,
            _purpose: EmailTokenPurpose,
            _did: &Did,
            _email: &str,
            token: &str,
            _expires_at: u64,
        ) -> Result<(), String> {
            self.tokens.lock().unwrap().push(token.to_owned());
            Ok(())
        }
    }

    let key_dir = tempfile::tempdir().unwrap();
    let plc = LifecyclePlc::default();
    let email_delivery = Arc::new(CapturingEmailDelivery::default());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("http://{addr}");

    let app = PdsBuilder::new(Did::new("did:web:pds.test").unwrap())
        .jwt_secret([0x55; 32])
        .pds_endpoint(&endpoint)
        .plc_signer(Arc::new(PdsSigningKey::from_bytes([0x66; 32]).unwrap()))
        .repository_key_port(Arc::new(
            FileRepositoryKeyPort::open(key_dir.path().join("keys")).unwrap(),
        ))
        .plc_directory(Arc::new(plc.clone()))
        .identity_resolver(Arc::new(Mutex::new(ResolvingIdentity::new(
            plc,
            ResolutionEnvironment::Development,
        ))))
        .email_token_delivery(email_delivery.clone())
        .admin_password("admin-secret")
        .build_memory()
        .unwrap();

    let persistent_state = app.persistent_state().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();
    let server_thread = std::thread::spawn(move || {
        let _ = app.serve_listener_until_stopped(
            listener,
            stop_flag,
            neco_atproto_pds::stderr_connection_failure_sink(),
        );
    });
    wait_ready(&endpoint);

    let admin_auth = format!("Basic {}", neco_base64::encode(b"admin:admin-secret"));
    let redirect_uri = "http://127.0.0.1:9310/cb";
    let client_id =
        "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9310%2Fcb&scope=atproto";
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let challenge = sha256_b64url(verifier.as_bytes());
    let secret = neco_p256::SecretKey::generate().unwrap();

    for (idx, transition) in ["suspend", "takedown", "deactivate", "delete"]
        .iter()
        .enumerate()
    {
        let handle = format!("life-{transition}.test");
        let password = format!("pw-{transition}-123");
        let (did, bearer_jwt) = create_account(&endpoint, &handle, &password);

        let (code_for_token, tok_nonce) = issue_auth_code_raw(
            &endpoint,
            &secret,
            client_id,
            redirect_uri,
            &challenge,
            &handle,
            &password,
            &format!("jti-life-par-tok-{idx}"),
        );
        let token_url = format!("{endpoint}/oauth/token");
        let ex_proof = sign_dpop_jwt(
            &secret,
            "POST",
            &token_url,
            current_unix_secs(),
            &format!("jti-life-ex-tok-{idx}"),
            Some(&tok_nonce),
            None,
            false,
        );
        let ex_body = form_encode(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("code", &code_for_token),
            ("code_verifier", verifier),
        ]);
        let ex_resp = http_request(
            "POST",
            &token_url,
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("dpop", &ex_proof),
            ],
            &ex_body,
        );
        assert_eq!(ex_resp.status, 200);
        let access_token = ex_resp.json()["access_token"].as_str().unwrap().to_owned();
        let refresh_token = ex_resp.json()["refresh_token"].as_str().unwrap().to_owned();

        let (pending_code, pending_nonce) = issue_auth_code_raw(
            &endpoint,
            &secret,
            client_id,
            redirect_uri,
            &challenge,
            &handle,
            &password,
            &format!("jti-life-par-pending-{idx}"),
        );

        let (consent_par_uri, consent_step1_csrf, _) = create_par_and_get_csrf(
            &endpoint,
            &secret,
            client_id,
            redirect_uri,
            &challenge,
            &format!("jti-life-par-consent-{idx}"),
        );
        let consent_signin = http_request(
            "POST",
            &format!("{endpoint}/oauth/authorize"),
            &[("content-type", "application/x-www-form-urlencoded")],
            &form_encode(&[
                ("client_id", client_id),
                ("request_uri", &consent_par_uri),
                ("csrf_token", &consent_step1_csrf),
                ("identifier", &handle),
                ("password", &password),
                ("decision", "signin"),
            ]),
        );
        assert_eq!(consent_signin.status, 200);

        match *transition {
            "suspend" | "takedown" => {
                let body = serde_json::to_vec(&json!({
                    "did": did,
                    "action": transition,
                }))
                .unwrap();
                let resp = http_request(
                    "POST",
                    &format!("{endpoint}/xrpc/neco.pds.admin.updateAccountStatus"),
                    &[
                        ("content-type", "application/json"),
                        ("authorization", &admin_auth),
                    ],
                    &body,
                );
                assert_eq!(resp.status, 200, "admin {transition} failed");
            }
            "deactivate" => {
                let resp = http_request(
                    "POST",
                    &format!("{endpoint}/xrpc/com.atproto.server.deactivateAccount"),
                    &[
                        ("content-type", "application/json"),
                        ("authorization", &format!("Bearer {bearer_jwt}")),
                    ],
                    b"{}",
                );
                assert_eq!(resp.status, 200, "deactivate failed");
            }
            "delete" => {
                let req_del = http_request(
                    "POST",
                    &format!("{endpoint}/xrpc/com.atproto.server.requestAccountDelete"),
                    &[("authorization", &format!("Bearer {bearer_jwt}"))],
                    &[],
                );
                assert_eq!(req_del.status, 200, "requestAccountDelete failed");
                let del_token = email_delivery
                    .tokens
                    .lock()
                    .unwrap()
                    .pop()
                    .expect("deletion token delivered");
                let del_body = serde_json::to_vec(&json!({
                    "did": did,
                    "password": password,
                    "token": del_token,
                }))
                .unwrap();
                let del_resp = http_request(
                    "POST",
                    &format!("{endpoint}/xrpc/com.atproto.server.deleteAccount"),
                    &[
                        ("content-type", "application/json"),
                        ("authorization", &format!("Bearer {bearer_jwt}")),
                    ],
                    &del_body,
                );
                assert_eq!(del_resp.status, 200, "deleteAccount failed");
            }
            _ => unreachable!(),
        }

        let remaining_tokens: Vec<_> = persistent_state
            .metadata()
            .list_kv(TABLE_OAUTH_TOKENS)
            .unwrap()
            .into_iter()
            .filter(|(_, bytes)| {
                serde_json::from_slice::<Value>(bytes)
                    .ok()
                    .and_then(|v| v.get("did").and_then(Value::as_str).map(|d| d == did))
                    .unwrap_or(false)
            })
            .collect();
        assert!(
            remaining_tokens.is_empty(),
            "TABLE_OAUTH_TOKENS must be empty for {did} after {transition}"
        );

        let remaining_codes: Vec<_> = persistent_state
            .metadata()
            .list_kv(TABLE_OAUTH_AUTH_CODES)
            .unwrap()
            .into_iter()
            .filter(|(_, bytes)| {
                serde_json::from_slice::<Value>(bytes)
                    .ok()
                    .and_then(|v| v.get("did").and_then(Value::as_str).map(|d| d == did))
                    .unwrap_or(false)
            })
            .collect();
        assert!(
            remaining_codes.is_empty(),
            "TABLE_OAUTH_AUTH_CODES must be empty for {did} after {transition}"
        );

        let remaining_pars: Vec<_> = persistent_state
            .metadata()
            .list_kv(TABLE_OAUTH_PAR_REQUESTS)
            .unwrap()
            .into_iter()
            .filter(|(_, bytes)| {
                serde_json::from_slice::<Value>(bytes)
                    .ok()
                    .and_then(|v| {
                        v.get("stage")
                            .and_then(|stage| stage.get("subject"))
                            .and_then(|subject| subject.get("did"))
                            .and_then(Value::as_str)
                            .map(|d| d == did)
                    })
                    .unwrap_or(false)
            })
            .collect();
        assert!(
            remaining_pars.is_empty(),
            "TABLE_OAUTH_PAR_REQUESTS must not retain Consent PAR for {did} after {transition}"
        );

        let pending_ex_proof = sign_dpop_jwt(
            &secret,
            "POST",
            &token_url,
            current_unix_secs(),
            &format!("jti-life-ex-after-{idx}"),
            Some(&pending_nonce),
            None,
            false,
        );
        let pending_ex_body = form_encode(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("code", &pending_code),
            ("code_verifier", verifier),
        ]);
        let pending_ex_resp = http_request(
            "POST",
            &token_url,
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("dpop", &pending_ex_proof),
            ],
            &pending_ex_body,
        );
        assert_eq!(
            pending_ex_resp.status, 400,
            "exchange_code must be rejected after {transition}"
        );
        assert_eq!(pending_ex_resp.json()["error"], "invalid_grant");

        let ref_nonce = pending_ex_resp
            .header("dpop-nonce")
            .expect("dpop-nonce")
            .to_owned();
        let ref_proof = sign_dpop_jwt(
            &secret,
            "POST",
            &token_url,
            current_unix_secs(),
            &format!("jti-life-ref-after-{idx}"),
            Some(&ref_nonce),
            None,
            false,
        );
        let ref_body = form_encode(&[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("refresh_token", &refresh_token),
        ]);
        let ref_resp = http_request(
            "POST",
            &token_url,
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("dpop", &ref_proof),
            ],
            &ref_body,
        );
        assert_eq!(
            ref_resp.status, 400,
            "refresh_token must be rejected after {transition}"
        );
        assert_eq!(ref_resp.json()["error"], "invalid_grant");

        let session_url = format!("{endpoint}/xrpc/com.atproto.server.getSession");
        let rs_init_proof = sign_dpop_jwt(
            &secret,
            "GET",
            &session_url,
            current_unix_secs(),
            &format!("jti-life-rs-init-{idx}"),
            None,
            Some(&access_token),
            false,
        );
        let rs_init = http_request(
            "GET",
            &session_url,
            &[
                ("authorization", &format!("DPoP {access_token}")),
                ("dpop", &rs_init_proof),
            ],
            &[],
        );
        let rs_nonce = rs_init
            .header("dpop-nonce")
            .expect("rs dpop-nonce")
            .to_owned();
        let rs_proof = sign_dpop_jwt(
            &secret,
            "GET",
            &session_url,
            current_unix_secs(),
            &format!("jti-life-rs-after-{idx}"),
            Some(&rs_nonce),
            Some(&access_token),
            false,
        );
        let rs_resp = http_request(
            "GET",
            &session_url,
            &[
                ("authorization", &format!("DPoP {access_token}")),
                ("dpop", &rs_proof),
            ],
            &[],
        );
        assert_eq!(
            rs_resp.status, 401,
            "DPoP access token must be rejected after {transition}"
        );

        let (new_req_uri, new_csrf, _) = create_par_and_get_csrf(
            &endpoint,
            &secret,
            client_id,
            redirect_uri,
            &challenge,
            &format!("jti-life-new-auth-{idx}"),
        );
        let new_auth_body = form_encode(&[
            ("client_id", client_id),
            ("request_uri", &new_req_uri),
            ("csrf_token", &new_csrf),
            ("identifier", &handle),
            ("password", &password),
            ("decision", "signin"),
        ]);
        let new_auth_resp = http_request(
            "POST",
            &format!("{endpoint}/oauth/authorize"),
            &[("content-type", "application/x-www-form-urlencoded")],
            &new_auth_body,
        );
        assert_eq!(
            new_auth_resp.status, 401,
            "new /oauth/authorize must be rejected after {transition}"
        );
    }

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = server_thread.join();
}

#[test]
fn authorize_two_step_security_invariants_and_switch_flow() {
    let pds = start_memory_pds();
    let endpoint = pds.endpoint().to_owned();
    let (alice_did, _bearer) = create_account(&endpoint, "two-step.test", "two-step-pw");

    let secret = neco_p256::SecretKey::generate().unwrap();
    let redirect_uri = "http://127.0.0.1:9401/cb";
    let client_id =
        "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9401%2Fcb&scope=atproto";
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let challenge = sha256_b64url(verifier.as_bytes());
    let auth_post_url = format!("{endpoint}/oauth/authorize");

    let (cancel_req_uri, cancel_csrf, _) = create_par_and_get_csrf(
        &endpoint,
        &secret,
        client_id,
        redirect_uri,
        &challenge,
        "jti-2step-cancel",
    );
    let cancel_resp = http_request(
        "POST",
        &auth_post_url,
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &cancel_req_uri),
            ("csrf_token", &cancel_csrf),
            ("decision", "deny"),
        ]),
    );
    assert_eq!(cancel_resp.status, 303);
    assert_no_store_headers(&cancel_resp);
    assert!(cancel_resp
        .header("set-cookie")
        .is_some_and(|v| v.contains("Max-Age=0")));
    assert!(cancel_resp
        .header("location")
        .is_some_and(|v| v.contains("error=access_denied")));

    let (request_uri, step1_csrf, _) = create_par_and_get_csrf(
        &endpoint,
        &secret,
        client_id,
        redirect_uri,
        &challenge,
        "jti-2step-main",
    );
    let mut auth_get_url = Url::parse(&auth_post_url).unwrap();
    auth_get_url
        .query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("request_uri", &request_uri);

    let direct_approve = http_request(
        "POST",
        &auth_post_url,
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step1_csrf),
            ("identifier", "two-step.test"),
            ("password", "two-step-pw"),
            ("decision", "approve"),
        ]),
    );
    assert_eq!(direct_approve.status, 400);
    assert_eq!(direct_approve.json()["error"], "invalid_request");

    let missing_decision = http_request(
        "POST",
        &auth_post_url,
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step1_csrf),
            ("identifier", "two-step.test"),
            ("password", "two-step-pw"),
        ]),
    );
    assert_eq!(missing_decision.status, 400);
    assert_eq!(missing_decision.json()["error"], "invalid_request");

    let unknown_decision = http_request(
        "POST",
        &auth_post_url,
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step1_csrf),
            ("decision", "unexpected"),
        ]),
    );
    assert_eq!(unknown_decision.status, 400);
    assert_eq!(unknown_decision.json()["error"], "invalid_request");

    let switch_on_signin = http_request(
        "POST",
        &auth_post_url,
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step1_csrf),
            ("decision", "switch"),
        ]),
    );
    assert_eq!(switch_on_signin.status, 400);
    assert_eq!(switch_on_signin.json()["error"], "invalid_request");

    let signin_resp = http_request(
        "POST",
        &auth_post_url,
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step1_csrf),
            ("identifier", "two-step.test"),
            ("password", "two-step-pw"),
            ("decision", "signin"),
        ]),
    );
    assert_eq!(signin_resp.status, 200);
    assert_html_security_headers(&signin_resp);
    let raw_set_cookie = signin_resp.header("set-cookie").expect("set-cookie");
    assert!(raw_set_cookie.contains("HttpOnly"));
    assert!(raw_set_cookie.contains("SameSite=Lax"));
    assert!(raw_set_cookie.contains("Path=/oauth/authorize"));
    assert!(raw_set_cookie.contains("Max-Age=300"));
    let cookie = extract_consent_cookie_pair(&signin_resp);
    let cookie_name = cookie.split_once('=').unwrap().0.to_owned();
    let step2_html = String::from_utf8(signin_resp.body).unwrap();
    assert!(step2_html.contains("Step 2 of 2 · Review permissions"));
    assert!(step2_html.contains("@two-step.test"));
    assert!(step2_html.contains(&alice_did));
    assert!(!step2_html.contains("<code"));
    let step2_csrf = extract_hidden_input(&step2_html, "csrf_token");
    assert_ne!(step2_csrf, step1_csrf);

    let signin_on_consent = http_request(
        "POST",
        &auth_post_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &cookie),
        ],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step2_csrf),
            ("identifier", "two-step.test"),
            ("password", "two-step-pw"),
            ("decision", "signin"),
        ]),
    );
    assert_eq!(signin_on_consent.status, 400);
    assert_eq!(signin_on_consent.json()["error"], "invalid_request");

    let reuse_step1_csrf = http_request(
        "POST",
        &auth_post_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &cookie),
        ],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step1_csrf),
            ("decision", "approve"),
        ]),
    );
    assert_eq!(reuse_step1_csrf.status, 400);
    assert_eq!(reuse_step1_csrf.json()["error"], "invalid_request");

    let same_browser_get = http_request("GET", auth_get_url.as_str(), &[("cookie", &cookie)], &[]);
    assert_eq!(same_browser_get.status, 200);
    assert_html_security_headers(&same_browser_get);
    let same_browser_html = String::from_utf8(same_browser_get.body).unwrap();
    assert!(same_browser_html.contains("Step 2 of 2 · Review permissions"));
    assert!(same_browser_html.contains("@two-step.test"));

    let approve_no_cookie = http_request(
        "POST",
        &auth_post_url,
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step2_csrf),
            ("decision", "approve"),
        ]),
    );
    assert_eq!(approve_no_cookie.status, 400);
    assert_eq!(approve_no_cookie.json()["error"], "invalid_request");

    let approve_wrong_cookie = http_request(
        "POST",
        &auth_post_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &format!("{cookie_name}=forged-token")),
        ],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step2_csrf),
            ("decision", "approve"),
        ]),
    );
    assert_eq!(approve_wrong_cookie.status, 400);
    assert_eq!(approve_wrong_cookie.json()["error"], "invalid_request");

    let switch_no_cookie = http_request(
        "POST",
        &auth_post_url,
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step2_csrf),
            ("decision", "switch"),
        ]),
    );
    assert_eq!(switch_no_cookie.status, 400);
    assert_eq!(switch_no_cookie.json()["error"], "invalid_request");

    let deny_no_cookie = http_request(
        "POST",
        &auth_post_url,
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step2_csrf),
            ("decision", "deny"),
        ]),
    );
    assert_eq!(deny_no_cookie.status, 400);
    assert_eq!(deny_no_cookie.json()["error"], "invalid_request");

    let dup_cookie_approve = http_request(
        "POST",
        &auth_post_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &format!("{cookie}; {cookie_name}=shadow")),
        ],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step2_csrf),
            ("decision", "approve"),
        ]),
    );
    assert_eq!(dup_cookie_approve.status, 400);
    assert_eq!(dup_cookie_approve.json()["error"], "invalid_request");

    for wrong_headers in [
        Vec::<(&str, &str)>::new(),
        vec![("cookie", "neco_oauth_consent_0000000000000000=wrong")],
    ] {
        let other_browser_get = http_request("GET", auth_get_url.as_str(), &wrong_headers, &[]);
        assert_eq!(other_browser_get.status, 400);
        assert_html_security_headers(&other_browser_get);
        assert!(
            other_browser_get.header("set-cookie").is_none(),
            "non-destructive GET mismatch must not clear any cookie"
        );
        let mismatch_html = String::from_utf8(other_browser_get.body).unwrap();
        assert!(!mismatch_html.contains("@two-step.test"));
        assert!(!mismatch_html.contains(&alice_did));
        assert!(!mismatch_html.contains(&step2_csrf));
        assert!(!mismatch_html.contains("csrf_token"));
        assert!(!mismatch_html.contains("<code"));
    }

    let switch_resp = http_request(
        "POST",
        &auth_post_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &cookie),
        ],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step2_csrf),
            ("decision", "switch"),
        ]),
    );
    assert_eq!(switch_resp.status, 200);
    assert_html_security_headers(&switch_resp);
    assert!(switch_resp
        .header("set-cookie")
        .is_some_and(|v| v.starts_with(&format!("{cookie_name}=")) && v.contains("Max-Age=0")));
    let after_switch_html = String::from_utf8(switch_resp.body).unwrap();
    assert!(after_switch_html.contains("Step 1 of 2 · Sign in"));
    let csrf_after_switch = extract_hidden_input(&after_switch_html, "csrf_token");
    assert_ne!(csrf_after_switch, step2_csrf);

    let stale_approve = http_request(
        "POST",
        &auth_post_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &cookie),
        ],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &step2_csrf),
            ("decision", "approve"),
        ]),
    );
    assert_eq!(stale_approve.status, 400);

    let (tab_b_uri, tab_b_csrf1, _) = create_par_and_get_csrf(
        &endpoint,
        &secret,
        client_id,
        redirect_uri,
        &challenge,
        "jti-2step-tab-b",
    );
    let tab_b_signin = http_request(
        "POST",
        &auth_post_url,
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &tab_b_uri),
            ("csrf_token", &tab_b_csrf1),
            ("identifier", "two-step.test"),
            ("password", "two-step-pw"),
            ("decision", "signin"),
        ]),
    );
    assert_eq!(tab_b_signin.status, 200);
    let tab_b_cookie = extract_consent_cookie_pair(&tab_b_signin);
    let tab_b_csrf2 =
        extract_hidden_input(&String::from_utf8(tab_b_signin.body).unwrap(), "csrf_token");

    let final_signin = http_request(
        "POST",
        &auth_post_url,
        &[("content-type", "application/x-www-form-urlencoded")],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &csrf_after_switch),
            ("identifier", "two-step.test"),
            ("password", "two-step-pw"),
            ("decision", "signin"),
        ]),
    );
    assert_eq!(final_signin.status, 200);
    let final_cookie = extract_consent_cookie_pair(&final_signin);
    assert_ne!(
        final_cookie.split_once('=').unwrap().0,
        tab_b_cookie.split_once('=').unwrap().0
    );
    let final_csrf =
        extract_hidden_input(&String::from_utf8(final_signin.body).unwrap(), "csrf_token");

    let combined_cookies = format!("{final_cookie}; {tab_b_cookie}");
    let approve_ok = http_request(
        "POST",
        &auth_post_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &combined_cookies),
        ],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &request_uri),
            ("csrf_token", &final_csrf),
            ("decision", "approve"),
        ]),
    );
    assert_eq!(approve_ok.status, 303);
    assert_no_store_headers(&approve_ok);
    assert!(approve_ok
        .header("set-cookie")
        .is_some_and(|v| v.starts_with(&format!("{cookie_name}=")) && v.contains("Max-Age=0")));
    assert!(approve_ok
        .header("location")
        .is_some_and(|v| v.contains("code=")));

    let tab_b_approve = http_request(
        "POST",
        &auth_post_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &tab_b_cookie),
        ],
        &form_encode(&[
            ("client_id", client_id),
            ("request_uri", &tab_b_uri),
            ("csrf_token", &tab_b_csrf2),
            ("decision", "approve"),
        ]),
    );
    assert_eq!(tab_b_approve.status, 303);
    assert!(tab_b_approve
        .header("location")
        .is_some_and(|v| v.contains("code=")));

    stop_pds(pds);
}

#[test]
fn authorize_step2_approve_rejects_account_suspended_or_deactivated_after_step1() {
    let pds = LocalPdsRuntime::start_with_admin_password(
        LocalPdsLaunch {
            bind: "127.0.0.1:0".parse().unwrap(),
            storage: LocalPdsStorage::Memory,
        },
        "pw-admin",
        neco_atproto_pds::stderr_connection_failure_sink(),
    )
    .expect("start PDS");
    wait_ready(pds.endpoint());
    let endpoint = pds.endpoint().to_owned();
    let admin_basic = format!("Basic {}", neco_base64::encode(b"admin:pw-admin"));
    let secret = neco_p256::SecretKey::generate().unwrap();
    let redirect_uri = "http://127.0.0.1:9402/cb";
    let client_id =
        "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9402%2Fcb&scope=atproto";
    let challenge =
        sha256_b64url(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~");

    for (idx, mode) in ["suspend", "deactivate"].iter().enumerate() {
        let handle = format!("mid-{mode}.test");
        let password = format!("mid-{mode}-pw");
        let (did, bearer_jwt) = create_account(&endpoint, &handle, &password);
        let (request_uri, step1_csrf, _) = create_par_and_get_csrf(
            &endpoint,
            &secret,
            client_id,
            redirect_uri,
            &challenge,
            &format!("jti-mid-{idx}"),
        );
        let signin = http_request(
            "POST",
            &format!("{endpoint}/oauth/authorize"),
            &[("content-type", "application/x-www-form-urlencoded")],
            &form_encode(&[
                ("client_id", client_id),
                ("request_uri", &request_uri),
                ("csrf_token", &step1_csrf),
                ("identifier", &handle),
                ("password", &password),
                ("decision", "signin"),
            ]),
        );
        assert_eq!(signin.status, 200);
        let cookie = extract_consent_cookie_pair(&signin);
        let step2_csrf =
            extract_hidden_input(&String::from_utf8(signin.body).unwrap(), "csrf_token");

        if *mode == "suspend" {
            let resp = http_request(
                "POST",
                &format!("{endpoint}/xrpc/neco.pds.admin.updateAccountStatus"),
                &[
                    ("content-type", "application/json"),
                    ("authorization", &admin_basic),
                ],
                &serde_json::to_vec(&json!({ "did": did, "action": "suspend" })).unwrap(),
            );
            assert_eq!(resp.status, 200);

            let reactivate = http_request(
                "POST",
                &format!("{endpoint}/xrpc/neco.pds.admin.updateAccountStatus"),
                &[
                    ("content-type", "application/json"),
                    ("authorization", &admin_basic),
                ],
                &serde_json::to_vec(&json!({ "did": did, "action": "activate" })).unwrap(),
            );
            assert_eq!(reactivate.status, 200);
        } else {
            let resp = http_request(
                "POST",
                &format!("{endpoint}/xrpc/com.atproto.server.deactivateAccount"),
                &[
                    ("content-type", "application/json"),
                    ("authorization", &format!("Bearer {bearer_jwt}")),
                ],
                b"{}",
            );
            assert_eq!(resp.status, 200);
        }

        let approve = http_request(
            "POST",
            &format!("{endpoint}/oauth/authorize"),
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("cookie", &cookie),
            ],
            &form_encode(&[
                ("client_id", client_id),
                ("request_uri", &request_uri),
                ("csrf_token", &step2_csrf),
                ("decision", "approve"),
            ]),
        );
        assert_eq!(
            approve.status,
            400,
            "Consent PAR must be atomically revoked during {mode} (even after reactivate): {}",
            String::from_utf8_lossy(&approve.body)
        );
        assert_eq!(approve.json()["error"], "invalid_request");
        assert_no_store_headers(&approve);
    }

    stop_pds(pds);
}

#[cfg(feature = "test-fixtures")]
#[allow(clippy::too_many_arguments)]
fn call_dpop_endpoint(
    secret: &neco_p256::SecretKey,
    method: &str,
    url: &str,
    access_token: &str,
    content_type: Option<&str>,
    body: &[u8],
    nonce: &mut Option<String>,
    jti_prefix: &str,
) -> RawHttpResponse {
    let parsed = Url::parse(url).unwrap();
    let mut htu = parsed.clone();
    htu.set_query(None);
    let htu_str = htu.as_str().to_owned();
    let ath = sha256_b64url(access_token.as_bytes());
    let auth = format!("DPoP {access_token}");

    for attempt in 0..2 {
        let proof = sign_dpop_jwt(
            secret,
            method,
            &htu_str,
            current_unix_secs(),
            &format!("{jti_prefix}-{attempt}"),
            nonce.as_deref(),
            Some(&ath),
            false,
        );
        let mut headers = vec![("authorization", auth.as_str()), ("dpop", proof.as_str())];
        if let Some(ct) = content_type {
            headers.push(("content-type", ct));
        }
        let resp = http_request(method, url, &headers, body);
        if let Some(fresh) = resp.header("dpop-nonce") {
            *nonce = Some(fresh.to_owned());
        }
        if resp.status == 401
            && resp
                .header("www-authenticate")
                .is_some_and(|v| v.contains("use_dpop_nonce"))
            && attempt == 0
        {
            continue;
        }
        return resp;
    }
    unreachable!()
}

#[test]
#[cfg(feature = "test-fixtures")]
fn admin_oauth_dpop_dual_auth_scope_and_revocation_e2e() {
    use neco_atproto_pds::AdminSettings;
    use neco_atproto_pds::ADMIN_OAUTH_SCOPE;

    assert_eq!(ADMIN_OAUTH_SCOPE, "neco:pds.admin");

    let dir = tempfile::tempdir().expect("tempdir");
    let free_port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let bind: SocketAddr = format!("127.0.0.1:{free_port}").parse().unwrap();

    let pds = LocalPdsRuntime::start_with_admin_password(
        LocalPdsLaunch {
            bind,
            storage: LocalPdsStorage::File(dir.path().to_path_buf()),
        },
        "basic-admin-secret",
        neco_atproto_pds::stderr_connection_failure_sink(),
    )
    .expect("start file PDS");
    wait_ready(pds.endpoint());
    let endpoint = pds.endpoint().to_owned();
    let basic_auth = format!("Basic {}", neco_base64::encode(b"admin:basic-admin-secret"));

    let (demo_did, demo_bearer) = create_account(&endpoint, "demo.test", "demo-password");
    let (admin_did, _admin_bearer) = create_account(&endpoint, "admin.test", "admin-password");
    let (backup_admin_did, _) = create_account(&endpoint, "backup-admin.test", "backup-password");

    let meta_before = http_request(
        "GET",
        &format!("{endpoint}/.well-known/oauth-authorization-server"),
        &[],
        &[],
    );
    assert_eq!(meta_before.status, 200);
    let scopes_before = meta_before.json()["scopes_supported"]
        .as_array()
        .unwrap()
        .clone();
    assert!(!scopes_before.iter().any(|s| s == ADMIN_OAUTH_SCOPE));

    let basic_stats = http_request(
        "GET",
        &format!("{endpoint}/xrpc/neco.pds.admin.getServerStats"),
        &[("authorization", &basic_auth)],
        &[],
    );
    assert_eq!(basic_stats.status, 200);

    let bearer_stats = http_request(
        "GET",
        &format!("{endpoint}/xrpc/neco.pds.admin.getServerStats"),
        &[("authorization", &format!("Bearer {demo_bearer}"))],
        &[],
    );
    assert_eq!(bearer_stats.status, 401);

    let unauth_stats = http_request(
        "GET",
        &format!("{endpoint}/xrpc/neco.pds.admin.getServerStats"),
        &[],
        &[],
    );
    assert_eq!(unauth_stats.status, 401);

    let dpop_when_empty = http_request(
        "GET",
        &format!("{endpoint}/xrpc/neco.pds.admin.getServerStats"),
        &[("authorization", "DPoP fake-token")],
        &[],
    );
    assert_eq!(dpop_when_empty.status, 401);
    assert_eq!(dpop_when_empty.json()["error"], "AuthenticationRequired");
    assert_no_store_headers(&dpop_when_empty);
    assert!(dpop_when_empty.header("dpop-nonce").is_some());
    assert_eq!(
        dpop_when_empty.header("www-authenticate"),
        Some("DPoP error=\"invalid_token\"")
    );

    pds.grant_admin_did(Did::new(&admin_did).unwrap())
        .expect("grant admin DID");

    let dpop_empty_token = http_request(
        "GET",
        &format!("{endpoint}/xrpc/neco.pds.admin.getServerStats"),
        &[("authorization", "DPoP   ")],
        &[],
    );
    assert_eq!(dpop_empty_token.status, 401);
    assert_eq!(dpop_empty_token.json()["error"], "AuthenticationRequired");
    assert_no_store_headers(&dpop_empty_token);
    assert!(dpop_empty_token.header("dpop-nonce").is_some());
    assert_eq!(
        dpop_empty_token.header("www-authenticate"),
        Some("DPoP error=\"invalid_token\"")
    );

    let meta_after = http_request(
        "GET",
        &format!("{endpoint}/.well-known/oauth-authorization-server"),
        &[],
        &[],
    );
    assert_eq!(meta_after.status, 200);
    let scopes_after = meta_after.json()["scopes_supported"]
        .as_array()
        .unwrap()
        .clone();
    assert!(scopes_after.iter().any(|s| s == ADMIN_OAUTH_SCOPE));

    let mut http = dev_http_client();
    let admin_client = OAuthClient::loopback(
        neco_atproto::HttpUrl::parse("http://127.0.0.1:9450/cb").unwrap(),
        vec!["atproto".into(), ADMIN_OAUTH_SCOPE.into()],
    )
    .unwrap();

    let mut demo_store = MemoryOAuthStore::default();
    let demo_begin = oauth_begin(
        &mut http,
        &mut demo_store,
        build_login_subject(&endpoint, &demo_did, "demo.test"),
        admin_client.clone(),
        OAuthExecutionControl::default(),
    )
    .expect("demo PAR succeeds before authentication");
    let demo_step1 = complete_browser_consent(
        demo_begin.authorization_url.as_str(),
        "demo.test",
        "demo-password",
        "approve",
    );
    assert_eq!(demo_step1.status, 403);
    assert!(demo_step1.header("set-cookie").is_none());
    let demo_err_html = String::from_utf8(demo_step1.body).unwrap();
    assert!(
        demo_err_html.contains("This account does not have administrator privileges on this PDS.")
    );
    assert!(demo_err_html.contains("Step 1 of 2 · Sign in"));

    let mut normal_store = MemoryOAuthStore::default();
    let normal_client = OAuthClient::loopback(
        neco_atproto::HttpUrl::parse("http://127.0.0.1:9451/cb").unwrap(),
        vec!["atproto".into(), "transition:generic".into()],
    )
    .unwrap();
    let normal_begin = oauth_begin(
        &mut http,
        &mut normal_store,
        build_login_subject(&endpoint, &admin_did, "admin.test"),
        normal_client,
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let normal_consent = complete_browser_consent(
        normal_begin.authorization_url.as_str(),
        "admin.test",
        "admin-password",
        "approve",
    );
    assert_eq!(normal_consent.status, 303);
    let normal_cb = Url::parse(normal_consent.header("location").unwrap()).unwrap();
    let _normal_session = oauth_complete(
        &mut http,
        &mut normal_store,
        &normal_begin.pending,
        normal_cb.query().unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    let insufficient_resp = oauth_resource(
        &mut http,
        &mut normal_store,
        OAuthResourceRequest::new(
            OAuthNetwork::Development,
            "GET",
            neco_atproto::HttpUrl::parse(&format!("{endpoint}/xrpc/neco.pds.admin.getServerStats"))
                .unwrap(),
            vec![],
            vec![],
        )
        .unwrap(),
        OAuthExecutionControl::default(),
    )
    .unwrap();
    assert_eq!(insufficient_resp.status, 403);
    let insufficient_json: Value = serde_json::from_slice(&insufficient_resp.body).unwrap();
    assert_eq!(insufficient_json["error"], "insufficient_scope");
    assert!(insufficient_resp
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("dpop-nonce")));
    assert!(insufficient_resp.headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("www-authenticate")
            && std::str::from_utf8(v).is_ok_and(|text| {
                text.contains("insufficient_scope") && text.contains("neco:pds.admin")
            })
    }));

    let secret = neco_p256::SecretKey::generate().unwrap();
    let raw_redirect = "http://127.0.0.1:9452/cb";
    let raw_client_id = "http://localhost/?redirect_uri=http%3A%2F%2F127.0.0.1%3A9452%2Fcb&scope=atproto+neco%3Apds.admin";
    let verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~";
    let challenge = sha256_b64url(verifier.as_bytes());
    let par_url = format!("{endpoint}/oauth/par");
    let token_url = format!("{endpoint}/oauth/token");

    let mut as_nonce = fetch_as_dpop_nonce(&endpoint, &secret, "jti-adm-e2e-init");
    let issue_admin_code = |as_nonce: &mut String, jti: &str| -> String {
        let proof = sign_dpop_jwt(
            &secret,
            "POST",
            &par_url,
            current_unix_secs(),
            jti,
            Some(as_nonce.as_str()),
            None,
            false,
        );
        let par_resp = http_request(
            "POST",
            &par_url,
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("dpop", &proof),
            ],
            &form_encode(&[
                ("response_type", "code"),
                ("client_id", raw_client_id),
                ("redirect_uri", raw_redirect),
                ("scope", "atproto neco:pds.admin"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ]),
        );
        assert_eq!(par_resp.status, 201);
        *as_nonce = par_resp.header("dpop-nonce").unwrap().to_owned();
        let req_uri = par_resp.json()["request_uri"].as_str().unwrap().to_owned();
        let mut auth_url = Url::parse(&format!("{endpoint}/oauth/authorize")).unwrap();
        auth_url
            .query_pairs_mut()
            .append_pair("client_id", raw_client_id)
            .append_pair("request_uri", &req_uri);
        let consent =
            complete_browser_consent(auth_url.as_str(), "admin.test", "admin-password", "approve");
        assert_eq!(consent.status, 303);
        Url::parse(consent.header("location").unwrap())
            .unwrap()
            .query_pairs()
            .find(|(k, _)| k == "code")
            .map(|(_, v)| v.into_owned())
            .unwrap()
    };

    let code = issue_admin_code(&mut as_nonce, "jti-adm-e2e-par-1");
    let tok_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &token_url,
        current_unix_secs(),
        "jti-adm-e2e-tok-1",
        Some(&as_nonce),
        None,
        false,
    );
    let tok_resp = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &tok_proof),
        ],
        &form_encode(&[
            ("grant_type", "authorization_code"),
            ("client_id", raw_client_id),
            ("redirect_uri", raw_redirect),
            ("code", &code),
            ("code_verifier", verifier),
        ]),
    );
    assert_eq!(tok_resp.status, 200);
    as_nonce = tok_resp.header("dpop-nonce").unwrap().to_owned();
    let admin_access = tok_resp.json()["access_token"].as_str().unwrap().to_owned();
    let admin_refresh = tok_resp.json()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let mut rs_nonce: Option<String> = None;

    let stats_resp = call_dpop_endpoint(
        &secret,
        "GET",
        &format!("{endpoint}/xrpc/neco.pds.admin.getServerStats"),
        &admin_access,
        None,
        &[],
        &mut rs_nonce,
        "jti-adm-stats",
    );
    assert_eq!(stats_resp.status, 200);
    assert!(stats_resp.header("dpop-nonce").is_some());
    assert_eq!(stats_resp.json()["accounts"]["total"], 3);

    let list_resp = call_dpop_endpoint(
        &secret,
        "GET",
        &format!("{endpoint}/xrpc/neco.pds.admin.listAccounts?limit=10"),
        &admin_access,
        None,
        &[],
        &mut rs_nonce,
        "jti-adm-list",
    );
    assert_eq!(list_resp.status, 200);
    assert!(list_resp.header("dpop-nonce").is_some());
    assert_eq!(list_resp.json()["accounts"].as_array().unwrap().len(), 3);

    let info_bad = call_dpop_endpoint(
        &secret,
        "GET",
        &format!("{endpoint}/xrpc/com.atproto.admin.getAccountInfo"),
        &admin_access,
        None,
        &[],
        &mut rs_nonce,
        "jti-adm-info-bad",
    );
    assert_eq!(info_bad.status, 400);
    assert!(
        info_bad.header("dpop-nonce").is_some(),
        "4xx response from admin route must still attach dpop-nonce"
    );

    let info_ok = call_dpop_endpoint(
        &secret,
        "GET",
        &format!("{endpoint}/xrpc/com.atproto.admin.getAccountInfo?did={demo_did}"),
        &admin_access,
        None,
        &[],
        &mut rs_nonce,
        "jti-adm-info-ok",
    );
    assert_eq!(info_ok.status, 200);
    assert!(info_ok.header("dpop-nonce").is_some());

    let invite_resp = call_dpop_endpoint(
        &secret,
        "POST",
        &format!("{endpoint}/xrpc/com.atproto.server.createInviteCode"),
        &admin_access,
        Some("application/json"),
        &serde_json::to_vec(&json!({ "useCount": 2 })).unwrap(),
        &mut rs_nonce,
        "jti-adm-invite",
    );
    assert_eq!(invite_resp.status, 200);
    assert!(invite_resp.header("dpop-nonce").is_some());
    let invite_code = invite_resp.json()["code"].as_str().unwrap().to_owned();

    let list_inv = call_dpop_endpoint(
        &secret,
        "GET",
        &format!("{endpoint}/xrpc/neco.pds.admin.listInviteCodes"),
        &admin_access,
        None,
        &[],
        &mut rs_nonce,
        "jti-adm-list-inv",
    );
    assert_eq!(list_inv.status, 200);
    assert!(list_inv.header("dpop-nonce").is_some());

    let dis_inv = call_dpop_endpoint(
        &secret,
        "POST",
        &format!("{endpoint}/xrpc/com.atproto.admin.disableInviteCodes"),
        &admin_access,
        Some("application/json"),
        &serde_json::to_vec(&json!({ "codes": [invite_code] })).unwrap(),
        &mut rs_nonce,
        "jti-adm-dis-inv",
    );
    assert_eq!(dis_inv.status, 200);
    assert!(dis_inv.header("dpop-nonce").is_some());

    let repos_resp = call_dpop_endpoint(
        &secret,
        "GET",
        &format!("{endpoint}/xrpc/neco.pds.admin.listRepos?limit=10"),
        &admin_access,
        None,
        &[],
        &mut rs_nonce,
        "jti-adm-repos",
    );
    assert_eq!(repos_resp.status, 200);
    assert!(repos_resp.header("dpop-nonce").is_some());

    let subj_resp = call_dpop_endpoint(
        &secret,
        "POST",
        &format!("{endpoint}/xrpc/com.atproto.admin.updateSubjectStatus"),
        &admin_access,
        Some("application/json"),
        &serde_json::to_vec(&json!({
            "subject": { "$type": "com.atproto.admin.defs#repoRef", "did": demo_did },
            "takedown": { "applied": true }
        }))
        .unwrap(),
        &mut rs_nonce,
        "jti-adm-subj",
    );
    assert_eq!(subj_resp.status, 200);
    assert!(subj_resp.header("dpop-nonce").is_some());

    let acct_status_resp = call_dpop_endpoint(
        &secret,
        "POST",
        &format!("{endpoint}/xrpc/neco.pds.admin.updateAccountStatus"),
        &admin_access,
        Some("application/json"),
        &serde_json::to_vec(&json!({ "did": demo_did, "action": "activate" })).unwrap(),
        &mut rs_nonce,
        "jti-adm-acct",
    );
    assert_eq!(acct_status_resp.status, 200);
    assert!(acct_status_resp.header("dpop-nonce").is_some());

    let pending_admin_code = issue_admin_code(&mut as_nonce, "jti-adm-e2e-par-2");

    let start_admin_step1 = |as_nonce: &mut String, jti: &str| -> (String, String, String) {
        let proof = sign_dpop_jwt(
            &secret,
            "POST",
            &par_url,
            current_unix_secs(),
            jti,
            Some(as_nonce.as_str()),
            None,
            false,
        );
        let par_resp = http_request(
            "POST",
            &par_url,
            &[
                ("content-type", "application/x-www-form-urlencoded"),
                ("dpop", &proof),
            ],
            &form_encode(&[
                ("response_type", "code"),
                ("client_id", raw_client_id),
                ("redirect_uri", raw_redirect),
                ("scope", "atproto neco:pds.admin"),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ]),
        );
        assert_eq!(par_resp.status, 201);
        *as_nonce = par_resp.header("dpop-nonce").unwrap().to_owned();
        let req_uri = par_resp.json()["request_uri"].as_str().unwrap().to_owned();
        let mut auth_url = Url::parse(&format!("{endpoint}/oauth/authorize")).unwrap();
        auth_url
            .query_pairs_mut()
            .append_pair("client_id", raw_client_id)
            .append_pair("request_uri", &req_uri);
        let get_resp = http_request("GET", auth_url.as_str(), &[], &[]);
        assert_eq!(get_resp.status, 200);
        let csrf1 = extract_hidden_input(&String::from_utf8(get_resp.body).unwrap(), "csrf_token");
        let signin = http_request(
            "POST",
            &format!("{endpoint}/oauth/authorize"),
            &[("content-type", "application/x-www-form-urlencoded")],
            &form_encode(&[
                ("client_id", raw_client_id),
                ("request_uri", &req_uri),
                ("csrf_token", &csrf1),
                ("identifier", "admin.test"),
                ("password", "admin-password"),
                ("decision", "signin"),
            ]),
        );
        assert_eq!(signin.status, 200);
        let cookie = extract_consent_cookie_pair(&signin);
        let csrf2 = extract_hidden_input(&String::from_utf8(signin.body).unwrap(), "csrf_token");
        (req_uri, csrf2, cookie)
    };
    let (mid_approve_uri, mid_approve_csrf, mid_approve_cookie) =
        start_admin_step1(&mut as_nonce, "jti-adm-e2e-par-3");
    let (mid_get_uri, _mid_get_csrf, mid_get_cookie) =
        start_admin_step1(&mut as_nonce, "jti-adm-e2e-par-4");

    stop_pds(pds);

    let revoked_settings = AdminSettings::new()
        .password("basic-admin-secret")
        .admin_dids([Did::new(&backup_admin_did).unwrap()]);
    let restarted = LocalPdsRuntime::start_with_admin_settings(
        LocalPdsLaunch {
            bind,
            storage: LocalPdsStorage::File(dir.path().to_path_buf()),
        },
        revoked_settings,
        neco_atproto_pds::stderr_connection_failure_sink(),
    )
    .expect("restart file PDS with revoked admin DID");
    wait_ready(restarted.endpoint());

    let revoked_step2_approve = http_request(
        "POST",
        &format!("{endpoint}/oauth/authorize"),
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &mid_approve_cookie),
        ],
        &form_encode(&[
            ("client_id", raw_client_id),
            ("request_uri", &mid_approve_uri),
            ("csrf_token", &mid_approve_csrf),
            ("decision", "approve"),
        ]),
    );
    assert_eq!(revoked_step2_approve.status, 403);
    assert_eq!(revoked_step2_approve.json()["error"], "access_denied");
    assert!(revoked_step2_approve
        .header("set-cookie")
        .is_some_and(|v| v.contains("Max-Age=0")));

    let deleted_par_retry = http_request(
        "POST",
        &format!("{endpoint}/oauth/authorize"),
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &mid_approve_cookie),
        ],
        &form_encode(&[
            ("client_id", raw_client_id),
            ("request_uri", &mid_approve_uri),
            ("csrf_token", &mid_approve_csrf),
            ("decision", "approve"),
        ]),
    );
    assert_eq!(deleted_par_retry.status, 400);
    assert_eq!(deleted_par_retry.json()["error"], "invalid_request");

    let mut mid_get_url = Url::parse(&format!("{endpoint}/oauth/authorize")).unwrap();
    mid_get_url
        .query_pairs_mut()
        .append_pair("client_id", raw_client_id)
        .append_pair("request_uri", &mid_get_uri);
    let revoked_step2_get = http_request(
        "GET",
        mid_get_url.as_str(),
        &[("cookie", &mid_get_cookie)],
        &[],
    );
    assert_eq!(revoked_step2_get.status, 403);
    assert_eq!(revoked_step2_get.json()["error"], "access_denied");
    assert!(revoked_step2_get
        .header("set-cookie")
        .is_some_and(|v| v.contains("Max-Age=0")));

    let mut rs_nonce_after: Option<String> = None;
    let revoked_stats = call_dpop_endpoint(
        &secret,
        "GET",
        &format!("{endpoint}/xrpc/neco.pds.admin.getServerStats"),
        &admin_access,
        None,
        &[],
        &mut rs_nonce_after,
        "jti-adm-revoked-stats",
    );
    assert_eq!(revoked_stats.status, 403);
    assert_eq!(revoked_stats.json()["error"], "AdminAuthorizationRequired");
    assert!(revoked_stats.header("dpop-nonce").is_some());

    let as_nonce_after = fetch_as_dpop_nonce(&endpoint, &secret, "jti-adm-revoked-as-init");
    let revoked_ref_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &token_url,
        current_unix_secs(),
        "jti-adm-revoked-ref",
        Some(&as_nonce_after),
        None,
        false,
    );
    let revoked_ref = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &revoked_ref_proof),
        ],
        &form_encode(&[
            ("grant_type", "refresh_token"),
            ("client_id", raw_client_id),
            ("refresh_token", &admin_refresh),
        ]),
    );
    assert_eq!(revoked_ref.status, 400);
    assert_eq!(revoked_ref.json()["error"], "invalid_grant");
    let as_nonce_after_2 = revoked_ref
        .header("dpop-nonce")
        .expect("dpop-nonce on revoked refresh")
        .to_owned();

    let access_after_consumed_refresh = call_dpop_endpoint(
        &secret,
        "GET",
        &format!("{endpoint}/xrpc/com.atproto.server.getSession"),
        &admin_access,
        None,
        &[],
        &mut rs_nonce_after,
        "jti-adm-consumed-access",
    );
    assert_eq!(
        access_after_consumed_refresh.status, 401,
        "paired access token must be deleted when revoked admin refresh fails"
    );

    let revoked_code_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &token_url,
        current_unix_secs(),
        "jti-adm-revoked-code",
        Some(&as_nonce_after_2),
        None,
        false,
    );
    let revoked_code = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &revoked_code_proof),
        ],
        &form_encode(&[
            ("grant_type", "authorization_code"),
            ("client_id", raw_client_id),
            ("redirect_uri", raw_redirect),
            ("code", &pending_admin_code),
            ("code_verifier", verifier),
        ]),
    );
    assert_eq!(revoked_code.status, 400);
    assert_eq!(revoked_code.json()["error"], "invalid_grant");
    let as_nonce_after_3 = revoked_code
        .header("dpop-nonce")
        .expect("dpop-nonce on revoked code")
        .to_owned();

    restarted
        .grant_admin_did(Did::new(&admin_did).unwrap())
        .expect("re-grant admin DID");
    let regrant_ref_proof = sign_dpop_jwt(
        &secret,
        "POST",
        &token_url,
        current_unix_secs(),
        "jti-adm-regrant-ref",
        Some(&as_nonce_after_3),
        None,
        false,
    );
    let regrant_ref = http_request(
        "POST",
        &token_url,
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("dpop", &regrant_ref_proof),
        ],
        &form_encode(&[
            ("grant_type", "refresh_token"),
            ("client_id", raw_client_id),
            ("refresh_token", &admin_refresh),
        ]),
    );
    assert_eq!(
        regrant_ref.status, 400,
        "consumed refresh token must remain unusable even after re-granting admin DID"
    );
    assert_eq!(regrant_ref.json()["error"], "invalid_grant");

    let basic_still_ok = http_request(
        "GET",
        &format!("{endpoint}/xrpc/neco.pds.admin.getServerStats"),
        &[("authorization", &basic_auth)],
        &[],
    );
    assert_eq!(basic_still_ok.status, 200);

    let bearer_still_rejected = http_request(
        "GET",
        &format!("{endpoint}/xrpc/neco.pds.admin.getServerStats"),
        &[("authorization", &format!("Bearer {demo_bearer}"))],
        &[],
    );
    assert_eq!(bearer_still_rejected.status, 401);

    stop_pds(restarted);

    let expected_cap =
        neco_atproto_pds::oauth::service::oauth_capability_identity(&admin_access).unwrap();
    let metadata =
        neco_atproto_pds::persistent_state::PersistentStateStore::open(dir.path()).unwrap();
    let receipt_entries = metadata
        .metadata()
        .list_kv(neco_atproto_pds::storage_ports::TABLE_ACCOUNT_TRANSITION_RECEIPTS)
        .unwrap();
    let oauth_receipts = receipt_entries
        .iter()
        .filter(|(_, bytes)| {
            serde_json::from_slice::<Value>(bytes)
                .ok()
                .and_then(|v| {
                    v.get("actor_capability_identity")
                        .and_then(Value::as_str)
                        .map(|cap| cap == expected_cap)
                })
                .unwrap_or(false)
        })
        .count();
    assert_eq!(
        oauth_receipts, 2,
        "updateSubjectStatus and updateAccountStatus receipts must record OAuth capability identity"
    );
}
