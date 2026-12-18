//! PDS builder and SdkPdsApp HTTP server entry point.
//! Provides `PdsBuilder` (builder pattern for constructing PDS apps),
//! `SdkPdsApp` (HTTP server with routing), and testing helpers.

use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::json::JsonValueExt;
use std::any::{Any, TypeId};
use std::collections::HashMap;
#[cfg(any(test, feature = "test-fixtures"))]
use std::future::Future;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use crate::api::PdsTokenIssuer;
use crate::core::{build_event_bus, PdsCore, PdsError, PdsEventBus, PdsGetRouteHandler};
use crate::http::{dispatch_xrpc_request, parse_host_handle, query_param};
use crate::plc_directory::PlcDirectoryPort;
use crate::routes::{routes, XrpcRouteMethod};
use crate::signing::{
    PersistentRepositoryAuthorityPort, RepositoryAuthorityPort, RepositoryKeyPort,
    RepositorySigningService,
};
use neco_atproto_core::{Did, Handle};
use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
use neco_atproto_identity::plc::PlcSigner;
use neco_atproto_identity::resolver::IdentityResolver;
use neco_atproto_server_core::auth::TokenValidator;
use neco_atproto_server_core::http_host::{self as host, App, IntoResponse, Request, Response};
use neco_atproto_server_core::{bearer_auth, xrpc_route};
use neco_atproto_xrpc::server::{AuthInfo, AuthScope, XrpcErrorResponse};

pub(crate) struct PdsCoreValidator {
    pub(crate) token_issuer: PdsTokenIssuer,
    pub(crate) store: crate::store_adapter::PdsStoreAdapter,
}

pub(crate) struct DeactivateAccountValidator<'a> {
    pub(crate) token_issuer: &'a PdsTokenIssuer,
    pub(crate) store: &'a crate::store_adapter::PdsStoreAdapter,
}

impl TokenValidator for DeactivateAccountValidator<'_> {
    fn validate(&self, token: &str) -> Result<AuthInfo, XrpcErrorResponse> {
        validate_bearer_token(self.token_issuer, self.store, token, false)
    }
}

fn validate_bearer_token(
    token_issuer: &PdsTokenIssuer,
    store: &crate::store_adapter::PdsStoreAdapter,
    token: &str,
    enforce_availability: bool,
) -> Result<AuthInfo, XrpcErrorResponse> {
    match token_issuer.verify(token) {
        Ok(claims) => {
            let session_key = crate::core::session_store_key(token).map_err(|cause| {
                XrpcErrorResponse::new(
                    500,
                    Some("InternalServerError".into()),
                    Some("session key digest failed".into()),
                )
                .with_source(cause)
            })?;
            let session = store
                .get_session(&session_key)
                .map_err(|cause| {
                    XrpcErrorResponse::new(
                        401,
                        Some("InvalidToken".into()),
                        Some("session lookup failed".into()),
                    )
                    .with_source(cause)
                })?
                .ok_or_else(|| {
                    XrpcErrorResponse::new(
                        401,
                        Some("InvalidToken".into()),
                        Some("session is revoked".into()),
                    )
                })?;
            let stored_did = crate::contracts::parse_exact_json_bytes(&session)
                .ok()
                .and_then(|value| {
                    value
                        .get("did")
                        .and_then(necoherence::exact_json::JsonValue::as_str)
                        .map(str::to_owned)
                });
            if stored_did.as_deref() != Some(claims.sub.as_str()) {
                return Err(XrpcErrorResponse::new(
                    401,
                    Some("InvalidToken".into()),
                    Some("session DID differs".into()),
                ));
            }
            let account_bytes = store
                .get_account_by_did(&claims.sub)
                .map_err(|cause| {
                    XrpcErrorResponse::new(
                        500,
                        Some("InternalServerError".into()),
                        Some("account lookup failed".into()),
                    )
                    .with_source(cause)
                })?
                .ok_or_else(|| {
                    XrpcErrorResponse::new(
                        401,
                        Some("InvalidToken".into()),
                        Some("account is absent".into()),
                    )
                })?;
            let account = PdsCore::decode_account_bytes(&account_bytes).map_err(|cause| {
                XrpcErrorResponse::new(
                    500,
                    Some("InternalServerError".into()),
                    Some("account decoding failed".into()),
                )
                .with_source(cause)
            })?;
            if account.credentials_revoked {
                return Err(XrpcErrorResponse::new(
                    401,
                    Some("InvalidToken".into()),
                    Some("account credentials are revoked".into()),
                ));
            }
            if enforce_availability && !account.permits_bearer_session() {
                return Err(XrpcErrorResponse::new(
                    403,
                    Some("Forbidden".into()),
                    Some("account is not available".into()),
                ));
            }
            Ok(AuthInfo {
                did: claims.sub,
                scope: if claims.raw_scope == "refresh" {
                    AuthScope::Transitional
                } else {
                    claims.scope
                },
            })
        }
        Err(PdsError::TokenExpired) => Err(XrpcErrorResponse::new(
            401,
            Some("ExpiredToken".into()),
            Some("token expired".into()),
        )),
        Err(error) => Err(XrpcErrorResponse::new(
            401,
            Some("InvalidToken".into()),
            Some("invalid token".into()),
        )
        .with_source(error)),
    }
}

impl TokenValidator for PdsCoreValidator {
    fn validate(&self, token: &str) -> Result<AuthInfo, XrpcErrorResponse> {
        validate_bearer_token(&self.token_issuer, &self.store, token, true)
    }
}

pub(crate) type SharedState = Arc<Mutex<PdsCore>>;

#[derive(Clone)]
pub struct SdkPdsApp {
    pub(crate) state: SharedState,
    validator: Arc<dyn TokenValidator>,
    event_bus: Option<Arc<PdsEventBus>>,
    get_routes: Vec<(String, PdsGetRouteHandler)>,
    plc_documents: Option<PlcDocumentLookup>,
}

pub(crate) type PlcDocumentLookup =
    Arc<dyn Fn(&Did) -> Result<Vec<u8>, IdentityFailure> + Send + Sync>;

impl SdkPdsApp {
    pub(crate) fn new(
        state: PdsCore,
        event_bus: Option<Arc<PdsEventBus>>,
        get_routes: Vec<(String, PdsGetRouteHandler)>,
    ) -> Self {
        let validator = Arc::new(PdsCoreValidator {
            token_issuer: state.token_issuer.clone(),
            store: state.store.clone(),
        }) as Arc<dyn TokenValidator>;
        Self {
            state: Arc::new(Mutex::new(state)),
            validator,
            event_bus,
            get_routes,
            plc_documents: None,
        }
    }

    pub(crate) fn serve_plc_documents(mut self, lookup: PlcDocumentLookup) -> Self {
        self.plc_documents = Some(lookup);
        self
    }

    pub fn serve(
        self,
        addr: SocketAddr,
        sink: crate::ConnectionFailureSink,
    ) -> Result<(), PdsError> {
        let listener = host::bind_listener(addr).map_err(|e| {
            PdsError::Internal(
                ServerFailure::new("serve", "listener binding failed")
                    .with_subject(addr.to_string())
                    .with_source(e),
            )
        })?;
        self.serve_listener(listener, sink)
    }

    pub fn serve_listener(
        self,
        listener: TcpListener,
        sink: crate::ConnectionFailureSink,
    ) -> Result<(), PdsError> {
        let router = self.build_router();
        host::serve(listener, router, sink).map_err(|e| {
            PdsError::Internal(
                ServerFailure::new("serve_listener", "HTTP serving failed").with_source(e),
            )
        })
    }

    pub fn serve_listener_until_stopped(
        self,
        listener: TcpListener,
        stop: Arc<std::sync::atomic::AtomicBool>,
        sink: crate::ConnectionFailureSink,
    ) -> Result<(), PdsError> {
        let router = self.build_router();
        host::serve_until_stopped(listener, router, stop, sink).map_err(|e| {
            PdsError::Internal(
                ServerFailure::new("serve_listener_until_stopped", "HTTP serving failed")
                    .with_source(e),
            )
        })
    }

    pub(crate) fn into_router(self) -> App<SharedState> {
        self.build_router()
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn persistent_state(
        &self,
    ) -> Result<crate::persistent_state::PersistentStateStore, PdsError> {
        let core = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                drop(poisoned);
                return Err(PdsError::Internal(ServerFailure::new(
                    "persistent_state",
                    "PDS state lock is poisoned",
                )));
            }
        };
        core.store.persistent_clone().map_err(|error| {
            PdsError::Internal(
                ServerFailure::new("persistent_state", "persistent state lock failed")
                    .with_source(error),
            )
        })
    }

    pub fn apply_owner_action(
        &self,
        did: &Did,
        action: crate::account_lifecycle::OwnerAction,
        observed_at: &str,
    ) -> Result<
        necoherence::exact_json::JsonValue,
        neco_atproto_server_core::context::PdsContextError,
    > {
        let mut core = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                drop(poisoned);
                return Err(
                    neco_atproto_server_core::context::PdsContextError::Internal(
                        ServerFailure::new("apply_owner_action", "PDS state lock is poisoned"),
                    ),
                );
            }
        };
        let actor = crate::account_lifecycle::AccountActor::Owner { did: did.clone() };
        crate::account::transition_persistent_account(
            &mut core,
            did,
            action.into_account_action(),
            &actor,
            None,
            observed_at,
        )
        .map(|outcome| outcome.output)
    }

    fn build_router(self) -> App<SharedState> {
        let state_arc = self.state;
        let validator = self.validator;
        let event_bus = self.event_bus;
        let get_routes = self.get_routes;
        let plc_documents = self.plc_documents;

        let mut router = App::new(state_arc.clone());

        macro_rules! route_goal {
            ($router:expr, $method:ident, $nsid:expr) => {{
                let validator = validator.clone();
                let route = $nsid;
                let route_path = xrpc_route(route.nsid);
                $router.route(
                    &route_path,
                    host::$method(move |req: Request, state: SharedState| {
                        let validator = validator.clone();
                        async move { dispatch_xrpc_request(route, req, state, validator.as_ref()) }
                    }),
                )
            }};
        }

        for route in routes() {
            router = match route.method {
                XrpcRouteMethod::Get => route_goal!(router, get, *route),
                XrpcRouteMethod::Post => route_goal!(router, post, *route),
            };
        }

        {
            let bus_opt = event_bus;
            router = router.route(
                &xrpc_route("com.atproto.sync.subscribeRepos"),
                host::any(move |req: Request, state: SharedState| {
                    let bus_opt = bus_opt.clone();
                    async move {
                        let ws = match neco_atproto_server_core::http_host::WebSocketUpgrade::from_request(&req) {
                            Some(ws) => ws,
                            None => {
                                return (
                                    neco_atproto_server_core::http_host::http::StatusCode::BAD_REQUEST,
                                    "websocket upgrade required",
                                )
                                    .into_response();
                            }
                        };
                        let bus = match bus_opt {
                            Some(ref b) => b.clone(),
                            None => {
                                return (
                                    neco_atproto_server_core::http_host::http::StatusCode::NOT_FOUND,
                                    "firehose not enabled",
                                )
                                    .into_response();
                            }
                        };
                        let query = req.raw_query().map(str::to_owned);
                        let cursor = query
                            .as_deref()
                            .and_then(|q| query_param(q, "cursor"))
                            .and_then(|c| c.parse().ok());
                        let authorization_state = Arc::downgrade(&state);
                        let authorizer: crate::firehose::EventDeliveryAuthorizer =
                            Arc::new(move |frame| {
                                authorization_state
                                    .upgrade()
                                    .is_some_and(|core_arc| {
                                        core_arc.lock().is_ok_and(|core| {
                                            crate::firehose::authorize_persistent_event_delivery(
                                                &core, frame,
                                            )
                                        })
                                    })
                            });
                        let replay_state = Arc::downgrade(&state);
                        let replay_source: crate::firehose::ReplaySource =
                            Arc::new(move |cursor| {
                                let core_arc = replay_state.upgrade().ok_or_else(|| {
                                    ServerFailure::new("replay_source", "PDS state is closed")
                                })?;
                                let core = match core_arc.lock() {
                                    Ok(guard) => guard,
                                    Err(poisoned) => {
                                        drop(poisoned);
                                        return Err(ServerFailure::new(
                                            "replay_source",
                                            "PDS state lock is poisoned",
                                        ));
                                    }
                                };
                                crate::firehose::classify_replay(&core, cursor)
                            });
                        let rx = bus.subscribe();
                        ws.on_upgrade(move |socket| async move {
                            crate::firehose::run_session_with_receiver(
                                socket,
                                rx,
                                cursor,
                                authorizer,
                                replay_source,
                            )
                            .await
                        })
                    }
                }),
            );
        }

        router = router.route(
            "/.well-known/atproto-did",
            host::get(|req: Request, state: SharedState| async move {
                let host_raw = req.headers().get("host").unwrap_or("").to_owned();
                let handle = match parse_host_handle(&host_raw) {
                    Some(h) => h,
                    None => {
                        return (
                            neco_atproto_server_core::http_host::http::StatusCode::NOT_FOUND,
                            "",
                        )
                            .into_response();
                    }
                };
                let Ok(s) = state.lock() else {
                    return (
                        neco_atproto_server_core::http_host::http::StatusCode::INTERNAL_SERVER_ERROR,
                        "",
                    )
                        .into_response();
                };
                match Handle::new(&handle)
                    .ok()
                    .and_then(|h| s.store.resolve_handle(h.as_str()).ok())
                    .and_then(|dids| dids.into_iter().next())
                {
                    Some(did) => (
                        [(
                            neco_atproto_server_core::http_host::http::header::CONTENT_TYPE,
                            "text/plain",
                        )],
                        did,
                    )
                        .into_response(),
                    None => (
                        neco_atproto_server_core::http_host::http::StatusCode::NOT_FOUND,
                        "",
                    )
                        .into_response(),
                }
            }),
        );

        router = router
            .route(
                "/.well-known/oauth-protected-resource",
                host::get(|_req: Request, state: SharedState| async move {
                    crate::oauth::http::handle_protected_resource_metadata(state)
                }),
            )
            .route(
                "/.well-known/oauth-authorization-server",
                host::get(|_req: Request, state: SharedState| async move {
                    crate::oauth::http::handle_authorization_server_metadata(state)
                }),
            )
            .route(
                "/oauth/par",
                host::post(|req: Request, state: SharedState| async move {
                    crate::oauth::http::handle_par(req, state)
                }),
            )
            .route(
                "/oauth/authorize",
                host::any(|req: Request, state: SharedState| async move {
                    crate::oauth::http::handle_authorize(req, state)
                }),
            )
            .route(
                "/oauth/token",
                host::post(|req: Request, state: SharedState| async move {
                    crate::oauth::http::handle_token(req, state)
                }),
            )
            .route(
                "/oauth/revoke",
                host::post(|req: Request, state: SharedState| async move {
                    crate::oauth::http::handle_revoke(req, state)
                }),
            );

        for route in crate::admin::ADMIN_ROUTES {
            let handler = route.handler;
            let endpoint = match route.method {
                XrpcRouteMethod::Get => host::get(
                    move |req: Request, state: SharedState| async move { handler(req, state) },
                ),
                XrpcRouteMethod::Post => {
                    host::post(move |req: Request, state: SharedState| async move {
                        handler(req, state)
                    })
                }
            };
            router = router.route(route.path, endpoint);
        }

        for (path, handler) in get_routes {
            router = router.route(
                &path,
                host::get(move |req: Request, _state: SharedState| {
                    let handler = handler.clone();
                    async move { handler(req).await }
                }),
            );
        }

        if let Some(lookup) = plc_documents {
            router = router.before_routing(move |request| read_plc_document(&lookup, request));
        }

        router.layer(neco_atproto_server_core::http_host::from_fn_with_state(
            validator,
            pds_auth_middleware,
        ))
    }
}

async fn pds_auth_middleware(
    validator: Arc<dyn TokenValidator>,
    mut request: Request,
    next: host::MiddlewareNext<SharedState>,
) -> Response {
    if crate::admin::is_admin_or_health_path(request.path())
        || matches!(
            request.path(),
            "/xrpc/com.atproto.server.deactivateAccount"
                | "/xrpc/com.atproto.server.activateAccount"
        )
    {
        request.extensions_mut().insert(AuthInfo::anonymous());
        return next.run(request).await;
    }
    let is_dpop = request
        .headers()
        .get(host::http::header::AUTHORIZATION)
        .is_some_and(|header| {
            header
                .get(..5)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("dpop "))
        });
    if is_dpop {
        request.extensions_mut().insert(AuthInfo::anonymous());
        return next.run(request).await;
    }
    bearer_auth(validator, request, next).await
}

fn read_plc_document(
    lookup: &PlcDocumentLookup,
    request: Request,
) -> Result<Request, host::HostResponse> {
    let path = crate::http::percent_decode(request.path());
    let Some(locator) = path.strip_prefix("/did:plc:") else {
        return Ok(request);
    };
    if request.method() != &host::http::Method::Get {
        return Ok(request);
    }
    let did = match Did::new(format!("did:plc:{locator}")) {
        Ok(did) => did,
        Err(_) => {
            return Err((host::http::StatusCode::BAD_REQUEST, "invalid PLC DID").into_response())
        }
    };
    Err(match lookup(&did) {
        Ok(document) => ([("content-type", "application/json")], document).into_response(),
        Err(error) => {
            let status = if error.kind() == IdentityFailureKind::DidNotFound {
                host::http::StatusCode::NOT_FOUND
            } else {
                host::http::StatusCode::INTERNAL_SERVER_ERROR
            };
            (
                status,
                [("content-type", "application/json")],
                serde_json::json!({
                    "error": format!("{:?}", error.kind()),
                    "message": error.to_string(),
                })
                .to_string(),
            )
                .into_response()
        }
    })
}

/// Public alias for backwards compatibility.
pub use SdkPdsApp as PdsApp;

pub struct PdsBuilder {
    server_did: Did,
    jwt_secret: Option<[u8; 32]>,
    pds_endpoint: Option<String>,
    available_user_domains: Vec<String>,
    contact_email: Option<String>,
    plc_signer: Option<Arc<dyn PlcSigner + Send + Sync>>,
    identity_resolver: Option<Arc<std::sync::Mutex<dyn IdentityResolver + Send>>>,
    plc_directory: Option<Arc<dyn PlcDirectoryPort>>,
    repository_key_port: Option<Arc<dyn RepositoryKeyPort>>,
    repository_authority_port: Option<Arc<dyn RepositoryAuthorityPort>>,
    email_token_delivery: Option<Arc<dyn crate::account::EmailTokenDeliveryPort>>,
    enable_firehose: bool,
    admin_settings: crate::AdminSettings,
    get_routes: Vec<(String, PdsGetRouteHandler)>,
    extensions: HashMap<TypeId, Box<dyn Any + Send + Sync>>,
    data_dir: Option<PathBuf>,
}

impl PdsBuilder {
    pub fn new(server_did: Did) -> Self {
        Self {
            server_did,
            jwt_secret: None,
            pds_endpoint: None,
            available_user_domains: Vec::new(),
            contact_email: None,
            plc_signer: None,
            identity_resolver: None,
            plc_directory: None,
            repository_key_port: None,
            repository_authority_port: None,
            email_token_delivery: None,
            enable_firehose: false,
            admin_settings: crate::AdminSettings::new(),
            get_routes: Vec::new(),
            extensions: HashMap::new(),
            data_dir: None,
        }
    }

    pub fn jwt_secret(mut self, secret: [u8; 32]) -> Self {
        self.jwt_secret = Some(secret);
        self
    }

    pub fn pds_endpoint(mut self, url: impl Into<String>) -> Self {
        self.pds_endpoint = Some(url.into());
        self
    }

    pub fn available_user_domains<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.available_user_domains = domains
            .into_iter()
            .map(Into::into)
            .map(|domain| domain.trim().to_owned())
            .filter(|domain| !domain.is_empty())
            .collect();
        self
    }

    pub fn contact_email(mut self, email: impl Into<String>) -> Self {
        let email = email.into();
        let trimmed = email.trim();
        self.contact_email = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        self
    }

    pub fn plc_signer(mut self, signer: Arc<dyn PlcSigner + Send + Sync>) -> Self {
        self.plc_signer = Some(signer);
        self
    }

    pub fn identity_resolver(
        mut self,
        resolver: Arc<std::sync::Mutex<dyn IdentityResolver + Send>>,
    ) -> Self {
        self.identity_resolver = Some(resolver);
        self
    }

    pub fn plc_directory(mut self, port: Arc<dyn PlcDirectoryPort>) -> Self {
        self.plc_directory = Some(port);
        self
    }

    pub fn repository_key_port(mut self, port: Arc<dyn RepositoryKeyPort>) -> Self {
        self.repository_key_port = Some(port);
        self
    }

    pub fn email_token_delivery(
        mut self,
        port: Arc<dyn crate::account::EmailTokenDeliveryPort>,
    ) -> Self {
        self.email_token_delivery = Some(port);
        self
    }

    pub fn enable_firehose(mut self) -> Self {
        self.enable_firehose = true;
        self
    }

    pub fn admin_password(mut self, password: impl Into<String>) -> Self {
        self.admin_settings = self.admin_settings.password(password);
        self
    }

    pub fn admin_did(mut self, did: Did) -> Self {
        self.admin_settings = self.admin_settings.admin_dids([did]);
        self
    }

    pub fn admin_dids<I: IntoIterator<Item = Did>>(mut self, dids: I) -> Self {
        self.admin_settings = self.admin_settings.admin_dids(dids);
        self
    }

    pub fn invite_code_required(mut self, required: bool) -> Self {
        self.admin_settings = self.admin_settings.invite_code_required(required);
        self
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn add_get_route<F, Fut>(mut self, path: &str, handler: F) -> Self
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        let handler: PdsGetRouteHandler = Arc::new(move |request| Box::pin(handler(request)));
        self.get_routes.push((path.to_owned(), handler));
        self
    }

    pub fn set_extension<T: std::any::Any + Send + Sync + 'static>(mut self, ext: T) -> Self {
        self.extensions.insert(TypeId::of::<T>(), Box::new(ext));
        self
    }

    pub fn data_dir(mut self, dir: impl AsRef<std::path::Path>) -> Self {
        self.data_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    pub fn build_memory(self) -> Result<SdkPdsApp, PdsError> {
        let store = crate::store_adapter::PdsStoreAdapter::new().map_err(|error| {
            PdsError::Internal(
                ServerFailure::new("build_memory", "in-memory PDS store initialization failed")
                    .with_source(error),
            )
        })?;
        self.build_with_store(store)
    }

    pub fn build_file(self) -> Result<SdkPdsApp, PdsError> {
        let directory = self.data_dir.clone().ok_or_else(|| {
            PdsError::Internal(ServerFailure::new(
                "build_file",
                "data_dir must be set for file-backed PDS",
            ))
        })?;
        if self.plc_signer.is_none() {
            return Err(PdsError::Internal(ServerFailure::new(
                "build_file",
                "plc_signer must be set for file-backed PDS",
            )));
        }
        if self.repository_key_port.is_none() {
            return Err(PdsError::Internal(ServerFailure::new(
                "build_file",
                "repository_key_port must be set for file-backed PDS",
            )));
        }
        if self.identity_resolver.is_none() {
            return Err(PdsError::Internal(ServerFailure::new(
                "build_file",
                "identity_resolver must be set for file-backed PDS",
            )));
        }
        if self.plc_directory.is_none() {
            return Err(PdsError::Internal(ServerFailure::new(
                "build_file",
                "plc_directory must be set for file-backed PDS",
            )));
        }
        let store = crate::store_adapter::PdsStoreAdapter::open(directory).map_err(|error| {
            PdsError::Internal(
                ServerFailure::new("build_file", "persistent PDS store opening failed")
                    .with_source(error),
            )
        })?;
        self.build_with_store(store)
    }

    #[cfg(all(feature = "test-fixtures", not(test)))]
    pub fn build_test_fixture(mut self) -> SdkPdsApp {
        self.configure_test_fixture();
        self.build_with_store(
            crate::store_adapter::PdsStoreAdapter::new()
                .expect("fixture PDS store construction cannot fail"),
        )
        .expect("fixture PDS construction cannot fail")
    }

    #[cfg(test)]
    pub(crate) fn build_test_fixture(mut self) -> SdkPdsApp {
        self.configure_test_fixture();
        self.build_with_store(
            crate::store_adapter::PdsStoreAdapter::new()
                .expect("fixture PDS store construction cannot fail"),
        )
        .expect("fixture PDS construction cannot fail")
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn build_file_test_fixture(mut self) -> Result<SdkPdsApp, PdsError> {
        let directory = self.data_dir.clone().ok_or_else(|| {
            PdsError::Internal(ServerFailure::new(
                "build_file_test_fixture",
                "data_dir must be set for file-backed PDS",
            ))
        })?;
        self.configure_test_fixture();
        let store = crate::store_adapter::PdsStoreAdapter::open(directory).map_err(|error| {
            PdsError::Internal(
                ServerFailure::new(
                    "build_file_test_fixture",
                    "persistent PDS store opening failed",
                )
                .with_source(error),
            )
        })?;
        self.build_with_store(store)
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    fn configure_test_fixture(&mut self) {
        let fixture = testing::FixtureRepositorySecurity::new();
        let plc_directory = testing::FixturePlcDirectory::default();
        self.plc_signer
            .get_or_insert_with(|| Arc::new(testing::test_plc_signer()));
        self.identity_resolver.get_or_insert_with(|| {
            Arc::new(std::sync::Mutex::new(
                neco_atproto_identity::resolver::ResolvingIdentity::new(
                    plc_directory.clone(),
                    neco_atproto_identity::resolver::ResolutionEnvironment::Development,
                ),
            ))
        });
        self.plc_directory
            .get_or_insert_with(|| Arc::new(plc_directory));
        self.repository_key_port
            .get_or_insert_with(|| Arc::new(fixture.clone()));
        self.repository_authority_port
            .get_or_insert_with(|| Arc::new(fixture));
    }

    fn build_with_store(
        self,
        store: crate::store_adapter::PdsStoreAdapter,
    ) -> Result<SdkPdsApp, PdsError> {
        let contracts = crate::contracts::PdsContracts::embedded().map_err(PdsError::Contracts)?;
        let secret = self.jwt_secret.ok_or_else(|| {
            PdsError::Internal(ServerFailure::new(
                "build_with_store",
                "jwt_secret must be set",
            ))
        })?;
        let pds_endpoint = self
            .pds_endpoint
            .unwrap_or_else(|| "https://pds.test".to_owned());
        let token_issuer = PdsTokenIssuer::new(secret);
        let repository_key_port = self.repository_key_port.ok_or_else(|| {
            PdsError::Internal(ServerFailure::new(
                "build_with_store",
                "repository_key_port must be configured",
            ))
        })?;
        let identity_resolver = self.identity_resolver.ok_or_else(|| {
            PdsError::Internal(ServerFailure::new(
                "build_with_store",
                "identity_resolver must be configured",
            ))
        })?;
        let plc_directory = self.plc_directory.ok_or_else(|| {
            PdsError::Internal(ServerFailure::new(
                "build_with_store",
                "plc_directory must be configured",
            ))
        })?;
        let repository_authority_port = self.repository_authority_port.unwrap_or_else(|| {
            Arc::new(PersistentRepositoryAuthorityPort::new(
                store.clone(),
                identity_resolver.clone(),
            ))
        });
        let repository_signing =
            RepositorySigningService::new(repository_key_port, repository_authority_port);
        crate::account_lifecycle::legacy::migrate_legacy_accounts(&store).map_err(|cause| {
            PdsError::Internal(
                ServerFailure::new("build_with_store", "legacy account migration failed")
                    .with_source(cause),
            )
        })?;
        let mut core = PdsCore::new_with_store(
            self.server_did,
            pds_endpoint,
            token_issuer,
            store,
            repository_signing,
            contracts,
        )?;

        let plc_signer = self.plc_signer.ok_or_else(|| {
            PdsError::Internal(ServerFailure::new(
                "build_with_store",
                "plc_signer must be configured",
            ))
        })?;
        core.available_user_domains = self.available_user_domains;
        core.contact_email = self.contact_email;
        core.admin_config = self.admin_settings.to_admin_config();
        core.plc_signer = Some(plc_signer);
        core.plc_directory = Some(plc_directory);
        core.identity_resolver = Some(identity_resolver);
        core.email_token_delivery = self.email_token_delivery;
        crate::plc_update::recover_pending_updates(&mut core).map_err(|cause| {
            PdsError::Internal(
                ServerFailure::new("build_with_store", "pending PLC update recovery failed")
                    .with_source(cause),
            )
        })?;
        crate::core::recover_pending_plc_geneses(&mut core)?;
        core.verify_repository_startup()?;

        core.extensions = self.extensions;

        let event_bus = if self.enable_firehose {
            let bus = Arc::new(build_event_bus(1024));
            let durable_cursor = core
                .store
                .read(|view| view.last_seq())
                .map_err(|err| {
                    PdsError::Internal(
                        ServerFailure::new("build_with_store", "persistent state lock failed")
                            .with_source(err),
                    )
                })?
                .map_err(|err| {
                    PdsError::Internal(
                        ServerFailure::new("build_with_store", "last event sequence lookup failed")
                            .with_source(err),
                    )
                })?;
            bus.resume_after(durable_cursor).map_err(|cause| {
                PdsError::Internal(
                    ServerFailure::new("build_with_store", "event bus resume failed")
                        .with_source(cause),
                )
            })?;
            core.event_bus = Some(bus.clone());
            Some(bus)
        } else {
            None
        };

        Ok(SdkPdsApp::new(core, event_bus, self.get_routes))
    }
}

#[cfg(any(test, feature = "test-fixtures"))]
pub mod testing {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use neco_atproto_core::{Did, Handle};
    use neco_atproto_identity::did_key::{encode_did_key, KeyAlgorithm};
    use neco_atproto_identity::failure::{IdentityFailure, IdentityFailureKind};
    use neco_atproto_identity::plc::PlcSigner;
    use neco_atproto_identity::plc::{SignedPlcOperation, VerifiedPlcState};
    use neco_atproto_identity::resolver::{IdentityTransport, ResolutionObservation};
    use neco_atproto_identity::types::{DidDocument, SourceKind};
    use neco_atproto_repo::commit_sign::VerifiedUnsignedCommit;

    use crate::api::PdsSigningKey;
    use crate::plc_directory::PlcDirectoryPort;
    use crate::signing::{
        AccountAuthorityInput, BoundRepositoryKey, DidAuthorityInput, DidAuthorityKind,
        PreparedRepositoryKey, RepositoryAuthorityPort, RepositoryKeyPort,
        RepositoryLifecycleState, RepositoryPublicKey, RepositorySigningFailure,
    };

    pub fn test_plc_signer() -> impl PlcSigner + Send + Sync {
        PdsSigningKey::from_bytes([0x42u8; 32]).expect("test signing key")
    }

    #[derive(Clone, Default)]
    pub(crate) struct FixturePlcDirectory {
        states: Arc<Mutex<BTreeMap<String, VerifiedPlcState>>>,
        observed: Arc<Mutex<BTreeMap<String, DidDocument>>>,
    }

    impl PlcDirectoryPort for FixturePlcDirectory {
        fn submit_operation(
            &self,
            did: &Did,
            operation: &SignedPlcOperation,
        ) -> Result<String, IdentityFailure> {
            let mut states = self.states.lock().expect("directory states");
            let state = match states.get(did.as_str()) {
                Some(previous) => previous.apply(operation)?,
                None => VerifiedPlcState::from_genesis(operation)?,
            };
            states.insert(did.as_str().to_owned(), state.clone());
            if state.did() != did {
                return Err(IdentityFailure::new(
                    IdentityFailureKind::Plc,
                    "fixture_submit",
                    "fixture-directory",
                    did.as_str(),
                    "genesis DID mismatch",
                ));
            }
            let document = state.document()?;
            let mut observed = match self.observed.lock() {
                Ok(guard) => guard,
                Err(poisoned) => {
                    drop(poisoned);
                    return Err(IdentityFailure::new(
                        IdentityFailureKind::Network,
                        "pds_identity",
                        "services/pds/src/builder.rs",
                        "identity",
                        "Network",
                    ));
                }
            };
            observed.insert(did.as_str().to_owned(), document);
            Ok(operation.cid().as_str().to_owned())
        }

        fn current_state(&self, did: &Did) -> Result<VerifiedPlcState, IdentityFailure> {
            self.states
                .lock()
                .expect("directory states")
                .get(did.as_str())
                .cloned()
                .ok_or_else(|| {
                    IdentityFailure::new(
                        IdentityFailureKind::DidNotFound,
                        "read_plc_state",
                        "test directory",
                        did.as_str(),
                        "DID not found",
                    )
                })
        }

        fn audit_cids(&self, did: &Did) -> Result<Vec<String>, IdentityFailure> {
            Ok(self
                .states
                .lock()
                .expect("directory states")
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

    impl IdentityTransport for FixturePlcDirectory {
        fn resolve_handle(
            &mut self,
            handle: &Handle,
        ) -> Result<ResolutionObservation, IdentityFailure> {
            let observed = match self.observed.lock() {
                Ok(guard) => guard,
                Err(poisoned) => {
                    drop(poisoned);
                    return Err(IdentityFailure::new(
                        IdentityFailureKind::Network,
                        "resolve_handle",
                        "fixture-directory",
                        handle.as_str(),
                        "directory mutex poisoned",
                    ));
                }
            };
            let document = observed
                .values()
                .find(|document| document.claimed_handle() == Some(handle))
                .ok_or_else(|| {
                    IdentityFailure::new(
                        IdentityFailureKind::HandleNotFound,
                        "resolve_handle",
                        "fixture-directory",
                        handle.as_str(),
                        "handle not found",
                    )
                })?;
            Ok(ResolutionObservation::new(
                "resolve_handle",
                "fixture-directory",
                serde_json::json!({"did": document.id().as_str()})
                    .to_string()
                    .into_bytes(),
                SourceKind::Fixture,
            ))
        }
        fn resolve_did(&mut self, did: &Did) -> Result<ResolutionObservation, IdentityFailure> {
            fn observe_document(
                raw: &serde_json::Value,
            ) -> Result<ResolutionObservation, IdentityFailure> {
                Ok(ResolutionObservation::new(
                    "resolve_did",
                    "fixture-directory",
                    raw.to_string().into_bytes(),
                    SourceKind::Fixture,
                ))
            }

            let document = {
                let observed = match self.observed.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => {
                        drop(poisoned);
                        return Err(IdentityFailure::new(
                            IdentityFailureKind::Network,
                            "pds_identity",
                            "services/pds/src/builder.rs",
                            "identity",
                            "Network",
                        ));
                    }
                };
                observed
                    .get(did.as_str())
                    .cloned()
                    .ok_or(IdentityFailure::new(
                        IdentityFailureKind::DidNotFound,
                        "pds_identity",
                        "services/pds/src/builder.rs",
                        "identity",
                        "DidNotFound",
                    ))?
            };
            let raw =
                crate::contracts::encode_exact_to_serde_value(document.raw()).map_err(|_| {
                    IdentityFailure::new(
                        IdentityFailureKind::MalformedResponse,
                        "pds_identity",
                        "services/pds/src/builder.rs",
                        "identity",
                        "MalformedResponse",
                    )
                })?;
            observe_document(&raw)
        }
    }

    #[derive(Clone)]
    pub(crate) struct FixtureRepositorySecurity {
        secret: neco_secp::SecretKey,
        did_key: String,
    }

    impl FixtureRepositorySecurity {
        pub fn new() -> Self {
            let secret = neco_secp::SecretKey::from_bytes([0x51; 32]).expect("fixture key");
            let public = secret.public_key().expect("fixture public key");
            let bytes = public.to_sec1_bytes();
            Self {
                secret,
                did_key: encode_did_key(
                    &neco_atproto_identity::did_key::ParsedDidKey::new(
                        KeyAlgorithm::Secp256k1,
                        &bytes,
                    )
                    .expect("fixture public key"),
                ),
            }
        }
    }

    impl Default for FixtureRepositorySecurity {
        fn default() -> Self {
            Self::new()
        }
    }

    impl RepositoryKeyPort for FixtureRepositorySecurity {
        fn prepare_key(&self) -> Result<PreparedRepositoryKey, RepositorySigningFailure> {
            let now =
                crate::api::pds_current_timestamp().map_err(RepositorySigningFailure::Clock)?;
            PreparedRepositoryKey::from_port(
                format!("fixture-{now}"),
                self.public_key(&Did::new("did:plc:fixture").expect("fixture DID"))?,
            )
        }

        fn bind_prepared_key(
            &self,
            prepared: &PreparedRepositoryKey,
            did: &Did,
        ) -> Result<BoundRepositoryKey, RepositorySigningFailure> {
            Ok(BoundRepositoryKey {
                did: did.clone(),
                key_identity: prepared
                    .public_key()
                    .identity()
                    .map_err(RepositorySigningFailure::Hash)?,
                public_key: prepared.public_key().clone(),
            })
        }

        fn discard_prepared_key(
            &self,
            _prepared: &PreparedRepositoryKey,
        ) -> Result<(), RepositorySigningFailure> {
            Ok(())
        }

        fn unbind_key(
            &self,
            _did: &Did,
            _key_identity: &str,
        ) -> Result<(), RepositorySigningFailure> {
            Ok(())
        }

        fn public_key(&self, _did: &Did) -> Result<RepositoryPublicKey, RepositorySigningFailure> {
            let public = self
                .secret
                .public_key()
                .map_err(RepositorySigningFailure::invalid_key_with_source)?;
            let bytes = public.to_sec1_bytes();
            Ok(RepositoryPublicKey::new(
                neco_atproto_identity::did_key::KeyAlgorithm::Secp256k1,
                &(bytes),
            )
            .expect("validated repository public key"))
        }

        fn sign(
            &self,
            _did: &Did,
            unsigned_commit: &VerifiedUnsignedCommit,
        ) -> Result<[u8; 64], RepositorySigningFailure> {
            let prehash = unsigned_commit.prehash().map_err(|cause| {
                RepositorySigningFailure::Hash(crate::content_hash::ContentHashFailure::Digest(
                    cause,
                ))
            })?;
            self.secret
                .sign_ecdsa_prehash(prehash)
                .map(|signature| signature.to_bytes())
                .map_err(RepositorySigningFailure::invalid_signature_with_source)
        }
    }

    impl RepositoryAuthorityPort for FixtureRepositorySecurity {
        fn account_authority(
            &self,
            did: &Did,
        ) -> Result<AccountAuthorityInput, RepositorySigningFailure> {
            Ok(AccountAuthorityInput {
                did: did.clone(),
                hosted: true,
                availability: crate::account::AccountAvailability::from_wire(
                    did,
                    "https://fixture.invalid",
                    true,
                    None,
                    1,
                )
                .map_err(RepositorySigningFailure::account_not_hosted_with_source)?,
                lifecycle: RepositoryLifecycleState::EmbeddedPdsActive,
                lifecycle_revision: 1,
            })
        }

        fn did_authority(&self, did: &Did) -> Result<DidAuthorityInput, RepositorySigningFailure> {
            let multibase = self.did_key.strip_prefix("did:key:").expect("did:key");
            let document_raw = serde_json::json!({
                "id": did.as_str(),
                "verificationMethod": [{"id": format!("{}#atproto", did.as_str()), "type": "Multikey", "controller": did.as_str(), "publicKeyMultibase": multibase}],
                "service": [{"id": "#atproto_pds", "type": "AtprotoPersonalDataServer", "serviceEndpoint": "https://pds.example"}],
            });
            Ok(DidAuthorityInput {
                did: did.clone(),
                pds_endpoint: "https://pds.example".to_owned(),
                document_revision: crate::signing::identity_document_revision(&document_raw)
                    .map_err(RepositorySigningFailure::Hash)?,
                document_raw,
                resolver_source_identity: "fixture.identity-resolver".to_owned(),
                resolver_source_version: 1,
                authority_kind: DidAuthorityKind::for_did(did),
                observation_source: format!("fixture-resolver:{}", did.as_str()),
            })
        }

        fn session_capability_active(
            &self,
            _did: &Did,
            capability_identity: &str,
        ) -> Result<bool, RepositorySigningFailure> {
            Ok(!capability_identity.is_empty())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_builder_has_no_local_plc_middleware() {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicBool, Ordering};

        let directory = testing::FixturePlcDirectory::default();
        let resolver = neco_atproto_identity::resolver::ResolvingIdentity::new(
            directory.clone(),
            neco_atproto_identity::resolver::ResolutionEnvironment::Development,
        );
        let app = PdsBuilder::new(Did::new("did:web:pds.example").expect("server DID"))
            .jwt_secret([0x21; 32])
            .plc_signer(Arc::new(testing::test_plc_signer()))
            .plc_directory(Arc::new(directory))
            .identity_resolver(Arc::new(Mutex::new(resolver)))
            .repository_key_port(Arc::new(testing::FixtureRepositorySecurity::new()))
            .build_memory()
            .expect("production builder");
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();
        let server = std::thread::spawn(move || {
            host::serve_until_stopped(
                listener,
                app.into_router(),
                server_stop,
                host::stderr_connection_failure_sink(),
            )
        });
        let mut stream = std::net::TcpStream::connect(address).expect("connect");
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .expect("timeout");
        write!(
            stream,
            "GET /did%3Aplc%3Aaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
        )
        .expect("request");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("response");
        stop.store(true, Ordering::Release);
        server.join().expect("join").expect("server");
        assert_eq!(response.split_whitespace().nth(1), Some("404"));
        assert!(!response.contains("DidNotFound"));
    }
}
