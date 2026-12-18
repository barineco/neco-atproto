use super::{
    runtime::{Runtime, Scope},
    values::endpoint,
    *,
};
use crate::http_url::HttpUrl;
use necoherence::network_effect::HostConfiguration;
use reqwest::{
    dns::{Addrs, Name, Resolve, Resolving},
    Method,
};
use std::{
    error::Error,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use url::Url;

pub struct OAuthHttpClient {
    pub(super) runtime: Runtime,
    pub(super) network: OAuthNetwork,
    configuration: HostConfiguration,
    connect_timeout: Duration,
    client: Option<reqwest::Client>,
    http_runtime: tokio::runtime::Runtime,
    #[cfg(test)]
    pub(super) routes: StaticRoutes,
    #[cfg(test)]
    pub(super) test_root: Option<Vec<u8>>,
}
impl OAuthHttpClient {
    pub fn new(
        network: OAuthNetwork,
        configuration: HostConfiguration,
        connect_timeout: Duration,
    ) -> Result<Self, OAuthFailure> {
        if connect_timeout.is_zero()
            || configuration.request_body_limit.to_u64().is_none()
            || configuration.response_body_limit.to_u64().is_none()
        {
            return Err(OAuthFailure::new(
                OAuthOperation::Decode,
                OAuthStage::Input,
                OAuthFailureKind::Configuration,
            ));
        }
        let http_runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|cause| {
                let mut f = OAuthFailure::new(
                    OAuthOperation::Decode,
                    OAuthStage::Input,
                    OAuthFailureKind::Configuration,
                );
                f.cause.io_kind = Some(cause.kind());
                f.cause.field = Some("http_runtime");
                f.cause.source = Some(Arc::new(cause));
                f
            })?;
        Ok(Self {
            runtime: Runtime::default(),
            network,
            configuration,
            connect_timeout,
            client: None,
            http_runtime,
            #[cfg(test)]
            routes: Default::default(),
            #[cfg(test)]
            test_root: None,
        })
    }
    pub fn network(&self) -> OAuthNetwork {
        self.network
    }
    fn client(
        &mut self,
        operation: OAuthOperation,
        stage: OAuthStage,
    ) -> Result<reqwest::Client, OAuthFailure> {
        if let Some(client) = &self.client {
            return Ok(client.clone());
        }
        let guard = self.http_runtime.enter();
        let mut resolver = hickory_resolver::TokioResolver::builder_tokio().map_err(|cause| {
            let mut f = OAuthFailure::new(operation, stage, OAuthFailureKind::Dns);
            f.cause.field = Some("dns_resolver");
            f.cause.source = Some(Arc::new(cause));
            f
        })?;
        resolver.options_mut().timeout = self.connect_timeout;
        resolver.options_mut().attempts = 1;
        resolver.options_mut().num_concurrent_reqs = 1;
        let resolver: Arc<dyn Resolve> = Arc::new(NetworkResolver(resolver.build(), self.network));
        #[cfg(test)]
        let resolver: Arc<dyn Resolve> = Arc::new(StaticResolver(self.routes.clone(), resolver));
        let builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .connect_timeout(self.connect_timeout)
            .dns_resolver(Arc::new(ResolverContact(resolver)));
        #[cfg(test)]
        let builder = if let Some(root) = &self.test_root {
            builder.add_root_certificate(reqwest::Certificate::from_der(root).map_err(|cause| {
                let mut f = OAuthFailure::new(operation, stage, OAuthFailureKind::Configuration);
                f.cause.field = Some("test_root");
                f.cause.source = Some(Arc::new(cause));
                f
            })?)
        } else {
            builder
        };
        let client = builder.build().map_err(|cause| {
            let mut f = OAuthFailure::new(operation, stage, OAuthFailureKind::Configuration);
            f.cause.field = Some("http_client");
            f.cause.source = Some(Arc::new(cause));
            f
        })?;
        drop(guard);
        self.client = Some(client.clone());
        Ok(client)
    }
    pub(super) fn execute(
        &mut self,
        scope: &Scope,
        stage: OAuthStage,
        request: Request,
    ) -> Result<OAuthResponse, OAuthFailure> {
        self.execute_exchange(scope, stage, request)
            .map_err(OAuthExecuteError::into_oauth_failure)
    }

    pub(super) fn execute_exchange(
        &mut self,
        scope: &Scope,
        stage: OAuthStage,
        request: Request,
    ) -> Result<OAuthResponse, OAuthExecuteError> {
        let id = self.runtime.identity().map_err(|f| {
            OAuthExecuteError::before(
                f.at(scope.operation, stage),
                crate::refresh_exchange::NotSentCause::InvalidRequest,
            )
        })?;
        let server = request.target.origin().ascii_serialization();
        let before = OAuthDispatchState::BeforeDispatch { id: id.clone() };
        let result = (|| -> Result<OAuthResponse, OAuthExecuteError> {
            endpoint(self.network, request.target.as_str()).map_err(|f| {
                OAuthExecuteError::before(f, crate::refresh_exchange::NotSentCause::InvalidEndpoint)
            })?;
            let remaining = self.runtime.remaining(scope).map_err(|f| {
                OAuthExecuteError::before(
                    f,
                    crate::refresh_exchange::NotSentCause::DeadlineBeforeSend,
                )
            })?;
            let request_limit =
                self.configuration
                    .request_body_limit
                    .to_u64()
                    .ok_or_else(|| {
                        OAuthExecuteError::before(
                            OAuthFailure::new(
                                scope.operation,
                                stage,
                                OAuthFailureKind::Configuration,
                            ),
                            crate::refresh_exchange::NotSentCause::InvalidHostConfiguration,
                        )
                    })?;
            let response_limit =
                self.configuration
                    .response_body_limit
                    .to_u64()
                    .ok_or_else(|| {
                        OAuthExecuteError::before(
                            OAuthFailure::new(
                                scope.operation,
                                stage,
                                OAuthFailureKind::Configuration,
                            ),
                            crate::refresh_exchange::NotSentCause::InvalidHostConfiguration,
                        )
                    })?;
            if request.body.len() as u64 > request_limit {
                return Err(OAuthExecuteError::before(
                    OAuthFailure::predicate(scope.operation, stage, OAuthPredicate::BodyLimit),
                    crate::refresh_exchange::NotSentCause::InvalidRequest,
                ));
            }
            let mut target = request.target.clone();
            target.set_fragment(None);
            #[cfg(test)]
            let has_test_route = self.routes.get(target.host_str().unwrap_or("")).is_some();
            #[cfg(not(test))]
            let has_test_route = false;
            if !has_test_route
                && match target.host() {
                    Some(url::Host::Ipv4(address)) => Some(IpAddr::V4(address)),
                    Some(url::Host::Ipv6(address)) => Some(IpAddr::V6(address)),
                    _ => None,
                }
                .is_some_and(|ip| !self.network.permits_address(ip))
            {
                return Err(OAuthExecuteError::before(
                    OAuthFailure::new(scope.operation, stage, OAuthFailureKind::Address),
                    crate::refresh_exchange::NotSentCause::InvalidEndpoint,
                ));
            }
            let client = self.client(scope.operation, stage).map_err(|f| {
                OAuthExecuteError::before(
                    f,
                    crate::refresh_exchange::NotSentCause::InvalidHostConfiguration,
                )
            })?;
            let mut builder = client
                .request(request.method, target)
                .body(request.body)
                .timeout(remaining);
            for (n, v) in request.headers {
                builder = builder.header(n, v);
            }
            let ready = builder.build().map_err(|cause| {
                let mut f = OAuthFailure::predicate(scope.operation, stage, OAuthPredicate::Input);
                f.cause.field = Some("request_builder");
                f.cause.source = Some(Arc::new(cause));
                OAuthExecuteError::before(f, crate::refresh_exchange::NotSentCause::InvalidRequest)
            })?;
            let remaining = self.runtime.remaining(scope).map_err(|f| {
                OAuthExecuteError::before(
                    f,
                    crate::refresh_exchange::NotSentCause::DeadlineBeforeSend,
                )
            })?;
            let mut dispatch = before.clone();
            let result = self.http_runtime.block_on(async {
                let work = async {
                    dispatch = OAuthDispatchState::Dispatched { id: id.clone() };
                    let mut response = client.execute(ready).await.map_err(|error| {
                        let is_connect = error.is_connect();
                        let failure = map_transport(error);
                        if is_connect {
                            OAuthExecuteError::Connect(failure)
                        } else {
                            let cause = if failure.kind == OAuthFailureKind::Deadline {
                                crate::refresh_exchange::UnknownCause::TimeoutAfterSend
                            } else {
                                crate::refresh_exchange::UnknownCause::TransportFailed
                            };
                            OAuthExecuteError::AfterDispatch { failure, cause }
                        }
                    })?;
                    let status = response.status().as_u16();
                    dispatch = OAuthDispatchState::ResponseObserved {
                        id: id.clone(),
                        status,
                    };
                    let headers = response
                        .headers()
                        .iter()
                        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
                        .collect::<Vec<_>>();
                    if response
                        .headers()
                        .get_all("content-encoding")
                        .iter()
                        .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
                    {
                        return Err(OAuthExecuteError::AfterDispatch {
                            failure: OAuthFailure::predicate(
                                scope.operation,
                                stage,
                                OAuthPredicate::Encoding,
                            ),
                            cause: crate::refresh_exchange::UnknownCause::UnsupportedEncoding,
                        });
                    }
                    let mut body = Vec::new();
                    while let Some(chunk) = response.chunk().await.map_err(|error| {
                        let failure = map_transport(error);
                        let cause = if failure.kind == OAuthFailureKind::Deadline {
                            crate::refresh_exchange::UnknownCause::TimeoutAfterSend
                        } else {
                            crate::refresh_exchange::UnknownCause::TransportFailed
                        };
                        OAuthExecuteError::AfterDispatch { failure, cause }
                    })? {
                        if body.len() as u64 + chunk.len() as u64 > response_limit {
                            return Err(OAuthExecuteError::AfterDispatch {
                                failure: OAuthFailure::predicate(
                                    scope.operation,
                                    stage,
                                    OAuthPredicate::BodyLimit,
                                ),
                                cause:
                                    crate::refresh_exchange::UnknownCause::ResponseBodyLimitExceeded,
                            });
                        }
                        body.extend_from_slice(&chunk);
                    }
                    Ok(OAuthResponse {
                        status,
                        headers,
                        body,
                        dispatch: OAuthDispatchState::ResponseObserved {
                            id: id.clone(),
                            status,
                        },
                        server: Some(server.clone()),
                    })
                };
                tokio::select! {
                    biased;
                    _ = cancelled(scope.control.cancellation.clone()) => {
                        let failure = OAuthFailure::new(scope.operation, stage, OAuthFailureKind::Cancelled);
                        if matches!(dispatch, OAuthDispatchState::NotStarted | OAuthDispatchState::BeforeDispatch { .. }) {
                            Err(OAuthExecuteError::before(failure, crate::refresh_exchange::NotSentCause::CancelledBeforeSend))
                        } else {
                            Err(OAuthExecuteError::AfterDispatch {
                                failure,
                                cause: crate::refresh_exchange::UnknownCause::CancelledAfterSend,
                            })
                        }
                    }
                    result = tokio::time::timeout(remaining, work) => match result {
                        Ok(inner) => inner,
                        Err(cause) => {
                            let mut failure = OAuthFailure::new(scope.operation, stage, OAuthFailureKind::Deadline);
                            failure.cause.field = Some("timeout");
                            failure.cause.source = Some(Arc::new(cause));
                            if matches!(dispatch, OAuthDispatchState::NotStarted | OAuthDispatchState::BeforeDispatch { .. }) {
                                Err(OAuthExecuteError::before(failure, crate::refresh_exchange::NotSentCause::DeadlineBeforeSend))
                            } else {
                                Err(OAuthExecuteError::AfterDispatch {
                                    failure,
                                    cause: crate::refresh_exchange::UnknownCause::DeadlineAfterSend,
                                })
                            }
                        }
                    }
                }
            });
            result.map_err(|err| err.with_dispatch(dispatch))
        })();
        result.map_err(|err| err.with_context(scope.operation, stage, server, before))
    }
}

pub(super) enum OAuthExecuteError {
    BeforeDispatch {
        failure: OAuthFailure,
        cause: crate::refresh_exchange::NotSentCause,
    },
    Connect(OAuthFailure),
    AfterDispatch {
        failure: OAuthFailure,
        cause: crate::refresh_exchange::UnknownCause,
    },
}

impl OAuthExecuteError {
    fn before(failure: OAuthFailure, cause: crate::refresh_exchange::NotSentCause) -> Self {
        Self::BeforeDispatch { failure, cause }
    }

    fn with_dispatch(mut self, dispatch: OAuthDispatchState) -> Self {
        match &mut self {
            Self::BeforeDispatch { failure, .. }
            | Self::Connect(failure)
            | Self::AfterDispatch { failure, .. } => {
                failure.dispatch = dispatch;
            }
        }
        self
    }

    fn with_context(
        mut self,
        operation: OAuthOperation,
        stage: OAuthStage,
        server: String,
        before: OAuthDispatchState,
    ) -> Self {
        match &mut self {
            Self::BeforeDispatch { failure, .. }
            | Self::Connect(failure)
            | Self::AfterDispatch { failure, .. } => {
                failure.operation = operation;
                failure.stage = stage;
                failure.server = Some(server);
                if failure.dispatch == OAuthDispatchState::NotStarted {
                    failure.dispatch = before;
                }
            }
        }
        self
    }

    pub(super) fn into_oauth_failure(self) -> OAuthFailure {
        match self {
            Self::BeforeDispatch { failure, .. }
            | Self::Connect(failure)
            | Self::AfterDispatch { failure, .. } => failure,
        }
    }
}
impl fmt::Debug for OAuthHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OAuthHttpClient")
    }
}
pub(super) struct Request {
    pub method: Method,
    pub target: Url,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
pub struct OAuthResourceRequest {
    pub(super) inner: Request,
}
impl OAuthResourceRequest {
    pub fn new(
        network: OAuthNetwork,
        method: &str,
        target: HttpUrl,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<Self, OAuthFailure> {
        let target = target.into_url();
        endpoint(network, target.as_str())?;
        let method = Method::from_bytes(method.as_bytes()).map_err(|cause| {
            let mut f = OAuthFailure::predicate(
                OAuthOperation::Resource,
                OAuthStage::Input,
                OAuthPredicate::Input,
            );
            f.cause.field = Some("method");
            f.cause.source = Some(Arc::new(cause));
            f
        })?;
        if headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("authorization") || n.eq_ignore_ascii_case("dpop"))
        {
            return Err(OAuthFailure::predicate(
                OAuthOperation::Resource,
                OAuthStage::Input,
                OAuthPredicate::Input,
            ));
        }
        Ok(Self {
            inner: Request {
                method,
                target,
                headers,
                body,
            },
        })
    }
}
#[derive(Clone)]
pub struct OAuthResponse {
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Vec<u8>,
    pub dispatch: OAuthDispatchState,
    pub(super) server: Option<String>,
}
impl fmt::Debug for OAuthResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthResponse")
            .field("status", &self.status)
            .field("dispatch", &self.dispatch)
            .field("byte_count", &self.body.len())
            .finish()
    }
}
impl OAuthResponse {
    pub(super) fn server_error(&self) -> Option<OAuthErrorCode> {
        let types = self.values("content-type");
        if self.status < 400
            || types.len() != 1
            || !types.first().is_some_and(|first| {
                std::str::from_utf8(first).is_ok_and(|value| {
                    value
                        .split(';')
                        .next()
                        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/json"))
                })
            })
        {
            return None;
        }
        let body: serde_json::Value = serde_json::from_slice(&self.body).ok()?;
        OAuthErrorCode::parse(body.get("error")?.as_str()?.to_owned())
    }
    pub(super) fn values(&self, name: &str) -> Vec<&[u8]> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
            .collect()
    }
    pub(super) fn json(
        &self,
        operation: OAuthOperation,
        stage: OAuthStage,
        status: u16,
    ) -> Result<serde_json::Value, OAuthFailure> {
        let fail = |p| OAuthFailure::predicate(operation, stage, p).observed(self);
        if self.status != status {
            return Err(fail(OAuthPredicate::Status));
        }
        let types = self.values("content-type");
        if types.len() != 1
            || !types.first().is_some_and(|first| {
                std::str::from_utf8(first).is_ok_and(|s| {
                    s.split(';')
                        .next()
                        .is_some_and(|s| s.trim().eq_ignore_ascii_case("application/json"))
                })
            })
        {
            return Err(fail(OAuthPredicate::MediaType));
        }
        serde_json::from_slice(&self.body).map_err(|cause| {
            let mut f =
                OAuthFailure::new(operation, stage, OAuthFailureKind::Decode).observed(self);
            f.cause.field = Some("json");
            f.cause.source = Some(Arc::new(cause));
            f
        })
    }
}
async fn cancelled(signal: OAuthCancellationSignal) {
    loop {
        if signal.is_cancelled() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
fn map_transport(error: reqwest::Error) -> OAuthFailure {
    let mut f = OAuthFailure::new(
        OAuthOperation::Decode,
        OAuthStage::Input,
        if error.is_timeout() {
            OAuthFailureKind::Deadline
        } else {
            OAuthFailureKind::Http
        },
    );
    let mut cause = error.source();
    while let Some(e) = cause {
        if contains_tls_error(e) {
            f.cause.tls_stage = Some(OAuthTlsStage::Handshake);
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            f.cause.io_kind.get_or_insert(io.kind());
            if io.get_ref().is_some_and(|e| e.is::<rustls::Error>()) {
                f.cause.tls_stage = Some(OAuthTlsStage::Handshake);
            }
        }
        if e.is::<SafeDns>() {
            f.kind = OAuthFailureKind::Dns;
        }
        if e.is::<SafeAddress>() {
            f.kind = OAuthFailureKind::Address;
        }
        cause = e.source();
    }
    f
}

fn contains_tls_error(mut cause: &(dyn Error + 'static)) -> bool {
    loop {
        if cause.is::<rustls::Error>() {
            return true;
        }
        if let Some(inner) = cause
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            cause = inner;
            continue;
        }
        let Some(source) = cause.source() else {
            return false;
        };
        cause = source;
    }
}
struct NetworkResolver(hickory_resolver::TokioResolver, OAuthNetwork);
impl Resolve for NetworkResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.0.clone();
        let network = self.1;
        let name = name.as_str().to_string();
        Box::pin(async move {
            let ips = match resolver.lookup_ip(name).await {
                Ok(ips) => ips,
                Err(err) => {
                    let _err = err;
                    return Err(Box::new(SafeDns) as Box<dyn Error + Send + Sync>);
                }
            };
            let ips = ips.iter().collect::<Vec<_>>();
            if ips.is_empty() || ips.iter().any(|ip| !network.permits_address(*ip)) {
                return Err(Box::new(SafeAddress) as Box<dyn Error + Send + Sync>);
            }
            Ok(Box::new(ips.into_iter().map(|ip| SocketAddr::new(ip, 0))) as Addrs)
        })
    }
}
#[cfg(test)]
#[derive(Clone, Default)]
pub(super) struct StaticRoutes(
    Arc<std::sync::RwLock<std::collections::BTreeMap<String, SocketAddr>>>,
);
#[cfg(test)]
impl StaticRoutes {
    pub(super) fn insert(&self, name: String, address: SocketAddr) -> Option<SocketAddr> {
        self.0.write().unwrap().insert(name, address)
    }
    fn get(&self, name: &str) -> Option<SocketAddr> {
        self.0
            .read()
            .unwrap()
            .get(name.trim_end_matches('.'))
            .copied()
    }
}
#[cfg(test)]
struct StaticResolver(StaticRoutes, Arc<dyn Resolve>);
#[cfg(test)]
impl Resolve for StaticResolver {
    fn resolve(&self, name: Name) -> Resolving {
        match self.0.get(name.as_str()) {
            Some(address) => {
                Box::pin(async move { Ok(Box::new(std::iter::once(address)) as Addrs) })
            }
            None => self.1.resolve(name),
        }
    }
}
#[derive(Debug)]
struct SafeDns;
impl fmt::Display for SafeDns {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DNS failure")
    }
}
impl Error for SafeDns {}
#[derive(Debug)]
struct SafeAddress;
impl fmt::Display for SafeAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Address rejected")
    }
}
impl Error for SafeAddress {}

impl OAuthNetwork {
    fn permits_address(self, address: IpAddr) -> bool {
        is_public_ip(address) || (self == Self::Development && address.is_loopback())
    }
}

fn is_public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_ipv4(address),
        IpAddr::V6(address) => is_public_ipv6(address),
    }
}

fn is_public_ipv4(address: Ipv4Addr) -> bool {
    let value = u32::from(address);
    ![
        (0x0000_0000, 8),
        (0x0a00_0000, 8),
        (0x6440_0000, 10),
        (0x7f00_0000, 8),
        (0xa9fe_0000, 16),
        (0xac10_0000, 12),
        (0xc000_0000, 24),
        (0xc000_0200, 24),
        (0xc01f_c400, 24),
        (0xc034_c100, 24),
        (0xc058_6300, 24),
        (0xc0a8_0000, 16),
        (0xc0af_3000, 24),
        (0xc612_0000, 15),
        (0xc633_6400, 24),
        (0xcb00_7100, 24),
        (0xe000_0000, 4),
        (0xf000_0000, 4),
    ]
    .iter()
    .any(|(network, bits)| value >> (32 - bits) == network >> (32 - bits))
}

fn is_public_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_public_ipv4(mapped);
    }
    let value = u128::from(address);
    ![
        (0u128, 128),
        (1u128, 128),
        (0x0000_0000_0000_0000_0000_ffff_0000_0000, 96),
        (0x0064_ff9b_0000_0000_0000_0000_0000_0000, 96),
        (0x0064_ff9b_0001_0000_0000_0000_0000_0000, 48),
        (0x0100_0000_0000_0000_0000_0000_0000_0000, 64),
        (0x2001_0000_0000_0000_0000_0000_0000_0000, 23),
        (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32),
        (0x2002_0000_0000_0000_0000_0000_0000_0000, 16),
        (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20),
        (0x5f00_0000_0000_0000_0000_0000_0000_0000, 16),
        (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),
        (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10),
        (0xff00_0000_0000_0000_0000_0000_0000_0000, 8),
    ]
    .iter()
    .any(|(network, bits)| value >> (128 - bits) == network >> (128 - bits))
}

struct ResolverContact(Arc<dyn Resolve>);
impl Resolve for ResolverContact {
    fn resolve(&self, name: Name) -> Resolving {
        self.0.resolve(name)
    }
}

#[cfg(test)]
mod network_tests {
    use super::*;

    #[test]
    fn development_adds_only_loopback_addresses_to_public_addresses() {
        for address in ["127.0.0.1", "127.0.0.2", "::1"] {
            let address = address.parse().unwrap();
            assert!(!OAuthNetwork::Public.permits_address(address));
            assert!(OAuthNetwork::Development.permits_address(address));
        }
        for address in [
            "10.0.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "fc00::1",
            "fe80::1",
            "0.0.0.0",
            "::",
        ] {
            let address = address.parse().unwrap();
            assert!(!OAuthNetwork::Public.permits_address(address));
            assert!(!OAuthNetwork::Development.permits_address(address));
        }
        for address in ["8.8.8.8", "2606:4700:4700::1111"] {
            let address = address.parse().unwrap();
            assert!(OAuthNetwork::Public.permits_address(address));
            assert!(OAuthNetwork::Development.permits_address(address));
        }
    }
}
