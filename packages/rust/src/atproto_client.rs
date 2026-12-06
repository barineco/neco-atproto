use crate::{
    adapter,
    client::{
        Client, ExecutionContext, InputBody, OperationInput, OperationOutput, OperationResponse,
        OperationSelection, SdkFailure,
    },
    credentials::StoredSession,
    execution_policy::{RouteAuthority, RouteRole, RouteSelection, SessionTokenPurpose},
    goals::{
        self, GoalEngine, GoalExecution, GoalFailure, GoalInputs, GoalOutcome, GoalRequest,
        GoalResponse, GoalSite, RecipeId, RecipeSelection,
    },
    http::xrpc_http_configuration,
    initialize_adapter, lexicon,
};
use neco_atproto_core::Did;
use neco_atproto_xrpc::{HttpHostAdapter, OperationExecutor};
use necoherence::exact_json::JsonValue;
use std::{
    fmt,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, PartialEq, Eq)]
pub struct Session {
    pub did: String,
    pub handle: String,
    pub access_jwt: String,
    pub refresh_jwt: Option<String>,
}

impl fmt::Debug for Session {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Session")
            .field("did", &self.did)
            .field("handle", &self.handle)
            .field("access_jwt", &"<redacted>")
            .field(
                "refresh_jwt",
                &self.refresh_jwt.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Debug)]
pub enum ClientFailure {
    InvalidEndpoint {
        endpoint: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    UnknownOperation(String),
    MissingSession(String),
    InvalidSession {
        detail: String,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
    Adapter(crate::AdapterInitializationFailure),
    NeedsInput(goals::GoalNeedsInput),
    Sdk(SdkFailure),
    Goal(GoalFailure),
    ResponseShape {
        detail: &'static str,
        source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
    },
}

impl fmt::Display for ClientFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEndpoint { endpoint, .. } => {
                write!(formatter, "invalid service endpoint: {endpoint}")
            }
            Self::UnknownOperation(operation) => {
                write!(formatter, "unknown AT Protocol operation: {operation}")
            }
            Self::MissingSession(operation) => {
                write!(formatter, "authenticated session required for {operation}")
            }
            Self::InvalidSession { detail, .. } => {
                write!(formatter, "invalid session state: {detail}")
            }
            Self::Adapter(cause) => write!(formatter, "{cause}"),
            Self::NeedsInput(requirements) => {
                write!(formatter, "missing recipe inputs: {requirements:?}")
            }
            Self::Sdk(cause) => write!(formatter, "{cause}"),
            Self::Goal(cause) => write!(formatter, "{cause}"),
            Self::ResponseShape { detail, .. } => {
                write!(formatter, "unexpected response shape: {detail}")
            }
        }
    }
}

impl std::error::Error for ClientFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidEndpoint { source, .. }
            | Self::InvalidSession { source, .. }
            | Self::ResponseShape { source, .. } => source
                .as_deref()
                .map(|error| error as &(dyn std::error::Error + 'static)),
            Self::Adapter(cause) => Some(cause),
            Self::Sdk(cause) => Some(cause),
            Self::Goal(cause) => Some(cause),
            Self::UnknownOperation(_) | Self::MissingSession(_) | Self::NeedsInput(_) => None,
        }
    }
}

impl From<SdkFailure> for ClientFailure {
    fn from(cause: SdkFailure) -> Self {
        Self::Sdk(cause)
    }
}

impl From<GoalFailure> for ClientFailure {
    fn from(cause: GoalFailure) -> Self {
        Self::Goal(cause)
    }
}

#[derive(Clone)]
pub struct AtprotoClient {
    endpoint: String,
    session: Option<Session>,
    client: Arc<Client>,
}

impl fmt::Debug for AtprotoClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AtprotoClient")
            .field("endpoint", &self.endpoint)
            .field("session", &self.session)
            .finish()
    }
}

impl AtprotoClient {
    pub fn new(endpoint: impl Into<String>) -> Result<Self, ClientFailure> {
        let raw = endpoint.into();
        let normalized = raw.trim_end_matches('/').to_owned();
        if !normalized.starts_with("http://") && !normalized.starts_with("https://") {
            return Err(ClientFailure::InvalidEndpoint {
                endpoint: raw,
                source: None,
            });
        }
        let client = Client::new()?;
        Ok(Self {
            endpoint: normalized,
            session: None,
            client: Arc::new(client),
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn session(&self) -> Option<&Session> {
        self.session.as_ref()
    }

    pub fn with_session(&self, session: Session) -> Self {
        Self {
            endpoint: self.endpoint.clone(),
            session: Some(session),
            client: Arc::clone(&self.client),
        }
    }

    pub fn with_bearer(
        &self,
        did: impl Into<String>,
        handle: impl Into<String>,
        access_jwt: impl Into<String>,
    ) -> Self {
        self.with_session(Session {
            did: did.into(),
            handle: handle.into(),
            access_jwt: access_jwt.into(),
            refresh_jwt: None,
        })
    }

    pub fn without_session(&self) -> Self {
        Self {
            endpoint: self.endpoint.clone(),
            session: None,
            client: Arc::clone(&self.client),
        }
    }

    pub fn call(
        &self,
        operation_id: &str,
        params: Option<JsonValue>,
        body: Option<JsonValue>,
    ) -> Result<Option<JsonValue>, ClientFailure> {
        let mut transport = HttpHostAdapter::new(
            &self.endpoint,
            "neco-atproto-client@1",
            xrpc_http_configuration(),
        );
        self.call_with_executor(operation_id, params, body, &mut transport)
    }

    pub fn call_with_executor(
        &self,
        operation_id: &str,
        params: Option<JsonValue>,
        body: Option<JsonValue>,
        executor: &mut dyn OperationExecutor,
    ) -> Result<Option<JsonValue>, ClientFailure> {
        let response = self.execute_operation(operation_id, params, body, executor)?;
        match response.output {
            OperationOutput::Empty => Ok(None),
            OperationOutput::Json(_) => {
                let text = std::str::from_utf8(response.http.body()).map_err(|source| {
                    ClientFailure::ResponseShape {
                        detail: "response body is not UTF-8",
                        source: Some(Box::new(source)),
                    }
                })?;
                let value = necoherence::exact_json::parse_json_text(text).map_err(|source| {
                    ClientFailure::ResponseShape {
                        detail: "invalid response JSON",
                        source: Some(source.into()),
                    }
                })?;
                Ok(Some(value))
            }
            OperationOutput::Binary { .. } => Err(ClientFailure::ResponseShape {
                detail: "expected JSON or empty output",
                source: None,
            }),
        }
    }

    fn execute_operation(
        &self,
        operation_id: &str,
        params: Option<JsonValue>,
        body: Option<JsonValue>,
        executor: &mut dyn OperationExecutor,
    ) -> Result<OperationResponse, ClientFailure> {
        let static_id = static_operation_id(operation_id)?;
        let (authority, role) = self.select_route(static_id)?;
        let route =
            RouteSelection::for_operation(static_id, &self.endpoint, role).map_err(|source| {
                ClientFailure::InvalidEndpoint {
                    endpoint: self.endpoint.clone(),
                    source: Some(Box::new(source)),
                }
            })?;
        let stored = match authority {
            RouteAuthority::Access | RouteAuthority::Refresh => {
                Some(self.stored_session(static_id)?)
            }
            _ => None,
        };
        let mut context = match authority {
            RouteAuthority::Anonymous => ExecutionContext::anonymous(route, executor)?,
            RouteAuthority::Access => ExecutionContext::bearer(
                route,
                executor,
                stored
                    .as_ref()
                    .ok_or_else(|| ClientFailure::MissingSession(static_id.to_owned()))?,
                SessionTokenPurpose::Access,
            )?,
            RouteAuthority::Refresh => ExecutionContext::bearer(
                route,
                executor,
                stored
                    .as_ref()
                    .ok_or_else(|| ClientFailure::MissingSession(static_id.to_owned()))?,
                SessionTokenPurpose::Refresh,
            )?,
            _ => return Err(ClientFailure::MissingSession(static_id.to_owned())),
        };
        let input = OperationInput {
            parameters: params.unwrap_or_else(|| JsonValue::Obj(Vec::new())),
            body: match body {
                Some(value) => InputBody::Json(value),
                None => InputBody::Empty,
            },
        };
        self.client
            .execute(OperationSelection::Lexicon(static_id), input, &mut context)
            .map_err(ClientFailure::Sdk)
    }

    fn call_typed<T: lexicon::WireValue + 'static>(
        &self,
        operation_id: &str,
        params: Option<JsonValue>,
        body: Option<JsonValue>,
    ) -> Result<T, ClientFailure> {
        let mut transport = HttpHostAdapter::new(
            &self.endpoint,
            "neco-atproto-client@1",
            xrpc_http_configuration(),
        );
        let response = self.execute_operation(operation_id, params, body, &mut transport)?;
        let typed = self
            .client
            .project(response, adapter::extract::<T>)
            .map_err(ClientFailure::Sdk)?;
        Ok(typed.output)
    }

    pub fn run_recipe(
        &self,
        recipe: RecipeId,
        inputs: GoalInputs,
    ) -> Result<GoalResponse, ClientFailure> {
        let engine = GoalEngine::new(&self.client)?;
        let mut stored_session = match &self.session {
            Some(_) => Some(self.stored_session("run_recipe")?),
            None => None,
        };
        let mut service = None;
        let now_seconds = current_unix_seconds();
        let sites = recipe.sites();
        let mut adapters: Vec<HttpHostAdapter> = sites
            .iter()
            .map(|_| {
                HttpHostAdapter::new(
                    &self.endpoint,
                    "neco-atproto-client-recipe@1",
                    xrpc_http_configuration(),
                )
            })
            .collect();
        let mut execution = GoalExecution::new(&mut stored_session, &mut service, now_seconds);
        let presence = match &self.session {
            Some(session) if session.refresh_jwt.is_some() => SessionPresence::WithRefresh,
            Some(_) => SessionPresence::AccessOnly,
            None if recipe.installs_session() => SessionPresence::AccessOnly,
            None => SessionPresence::Anonymous,
        };
        for (site, adapter) in sites.iter().zip(adapters.iter_mut()) {
            let (authority, role) =
                select_route_for(self.client.policy(), site.operation, presence)?;
            let route = RouteSelection::for_operation(site.operation, &self.endpoint, role)
                .map_err(|source| ClientFailure::InvalidEndpoint {
                    endpoint: self.endpoint.clone(),
                    source: Some(Box::new(source)),
                })?;
            let bound = match authority {
                RouteAuthority::Anonymous => GoalSite::anonymous(route, adapter)?,
                RouteAuthority::Access => {
                    GoalSite::bearer(route, adapter, SessionTokenPurpose::Access)?
                }
                RouteAuthority::Refresh => {
                    GoalSite::bearer(route, adapter, SessionTokenPurpose::Refresh)?
                }
                _ => return Err(ClientFailure::MissingSession(site.operation.to_owned())),
            };
            execution.bind(recipe, site.id, bound);
        }
        match engine.execute(
            GoalRequest {
                goal: recipe.goal(),
                recipe: RecipeSelection::Explicit(recipe),
                inputs,
            },
            &mut execution,
        ) {
            GoalOutcome::Completed(response) => Ok(response),
            GoalOutcome::Failed(failure) => Err(ClientFailure::Goal(failure)),
            GoalOutcome::NeedsInput(requirements) => Err(ClientFailure::NeedsInput(requirements)),
        }
    }

    pub fn login(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<(Self, Session), ClientFailure> {
        let body = JsonValue::Obj(vec![
            (
                "identifier".to_owned(),
                JsonValue::Str(identifier.to_owned()),
            ),
            ("password".to_owned(), JsonValue::Str(password.to_owned())),
        ]);
        let output = self
            .call("com.atproto.server.createSession", None, Some(body))?
            .ok_or(ClientFailure::ResponseShape {
                detail: "missing createSession payload",
                source: None,
            })?;
        let session = parse_session(&output)?;
        Ok((self.with_session(session.clone()), session))
    }

    pub fn get_profile(
        &self,
        actor: &str,
    ) -> Result<lexicon::app_bsky_actor_getProfile__defs_main_output_schema, ClientFailure> {
        let params = JsonValue::Obj(vec![("actor".to_owned(), JsonValue::Str(actor.to_owned()))]);
        self.call_typed("app.bsky.actor.getProfile", Some(params), None)
    }

    pub fn get_timeline(
        &self,
        limit: Option<u64>,
        cursor: Option<&str>,
    ) -> Result<lexicon::app_bsky_feed_getTimeline__defs_main_output_schema, ClientFailure> {
        let mut fields = Vec::new();
        if let Some(limit) = limit {
            fields.push(("limit".to_owned(), JsonValue::Num(limit.into())));
        }
        if let Some(cursor) = cursor {
            fields.push(("cursor".to_owned(), JsonValue::Str(cursor.to_owned())));
        }
        self.call_typed(
            "app.bsky.feed.getTimeline",
            Some(JsonValue::Obj(fields)),
            None,
        )
    }

    pub fn create_post(
        &self,
        text: &str,
        created_at: Option<&str>,
    ) -> Result<lexicon::com_atproto_repo_createRecord__defs_main_output_schema, ClientFailure>
    {
        let session = self.session.as_ref().ok_or_else(|| {
            ClientFailure::MissingSession("com.atproto.repo.createRecord".to_owned())
        })?;
        let timestamp = match created_at {
            Some(value) => value.to_owned(),
            None => current_utc_rfc3339(),
        };
        let record = JsonValue::Obj(vec![
            (
                "$type".to_owned(),
                JsonValue::Str("app.bsky.feed.post".to_owned()),
            ),
            ("text".to_owned(), JsonValue::Str(text.to_owned())),
            ("createdAt".to_owned(), JsonValue::Str(timestamp)),
        ]);
        let body = JsonValue::Obj(vec![
            ("repo".to_owned(), JsonValue::Str(session.did.clone())),
            (
                "collection".to_owned(),
                JsonValue::Str("app.bsky.feed.post".to_owned()),
            ),
            ("record".to_owned(), record),
        ]);
        self.call_typed("com.atproto.repo.createRecord", None, Some(body))
    }

    pub fn get_post_thread(
        &self,
        uri: &str,
        depth: Option<u64>,
    ) -> Result<lexicon::app_bsky_feed_getPostThread__defs_main_output_schema, ClientFailure> {
        let mut fields = vec![("uri".to_owned(), JsonValue::Str(uri.to_owned()))];
        if let Some(depth) = depth {
            fields.push(("depth".to_owned(), JsonValue::Num(depth.into())));
        }
        self.call_typed(
            "app.bsky.feed.getPostThread",
            Some(JsonValue::Obj(fields)),
            None,
        )
    }

    fn select_route(
        &self,
        operation_id: &str,
    ) -> Result<(RouteAuthority, RouteRole), ClientFailure> {
        let presence = match &self.session {
            None => SessionPresence::Anonymous,
            Some(session) if session.refresh_jwt.is_some() => SessionPresence::WithRefresh,
            Some(_) => SessionPresence::AccessOnly,
        };
        select_route_for(self.client.policy(), operation_id, presence)
    }

    fn stored_session(&self, operation: &str) -> Result<StoredSession, ClientFailure> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| ClientFailure::MissingSession(operation.to_owned()))?;
        let did =
            Did::new(session.did.clone()).map_err(|source| ClientFailure::InvalidSession {
                detail: "invalid session DID".to_owned(),
                source: Some(Box::new(source)),
            })?;
        let resource = self
            .endpoint
            .parse()
            .map_err(|source| ClientFailure::InvalidEndpoint {
                endpoint: self.endpoint.clone(),
                source: Some(Box::new(source)),
            })?;
        StoredSession::bearer(
            did,
            resource,
            session.access_jwt.clone(),
            session.refresh_jwt.clone(),
        )
        .map_err(|source| ClientFailure::InvalidSession {
            detail: source.to_string(),
            source: Some(Box::new(source)),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionPresence {
    Anonymous,
    AccessOnly,
    WithRefresh,
}

fn select_route_for(
    policy: &crate::ExecutionPolicy,
    operation_id: &str,
    presence: SessionPresence,
) -> Result<(RouteAuthority, RouteRole), ClientFailure> {
    if matches!(presence, SessionPresence::WithRefresh) {
        if let Some(role) = policy
            .route_roles(operation_id, RouteAuthority::Refresh)
            .into_iter()
            .next()
        {
            return Ok((RouteAuthority::Refresh, role));
        }
    }
    if matches!(
        presence,
        SessionPresence::AccessOnly | SessionPresence::WithRefresh
    ) {
        if let Some(role) = policy
            .route_roles(operation_id, RouteAuthority::Access)
            .into_iter()
            .next()
        {
            return Ok((RouteAuthority::Access, role));
        }
    }
    if let Some(role) = policy
        .route_roles(operation_id, RouteAuthority::Anonymous)
        .into_iter()
        .next()
    {
        return Ok((RouteAuthority::Anonymous, role));
    }
    Err(ClientFailure::MissingSession(operation_id.to_owned()))
}

fn static_operation_id(operation_id: &str) -> Result<&'static str, ClientFailure> {
    let library = initialize_adapter().map_err(ClientFailure::Adapter)?;
    library
        .operations
        .iter()
        .find(|operation| operation.identity == operation_id)
        .map(|operation| operation.identity.as_str())
        .ok_or_else(|| ClientFailure::UnknownOperation(operation_id.to_owned()))
}

fn parse_session(value: &JsonValue) -> Result<Session, ClientFailure> {
    let JsonValue::Obj(fields) = value else {
        return Err(ClientFailure::ResponseShape {
            detail: "session payload must be an object",
            source: None,
        });
    };
    let get_str = |key: &str| {
        fields.iter().find_map(|(name, field)| {
            if name == key {
                match field {
                    JsonValue::Str(text) => Some(text.clone()),
                    _ => None,
                }
            } else {
                None
            }
        })
    };
    let did = get_str("did").ok_or(ClientFailure::ResponseShape {
        detail: "missing session did",
        source: None,
    })?;
    let handle = get_str("handle").ok_or(ClientFailure::ResponseShape {
        detail: "missing session handle",
        source: None,
    })?;
    let access_jwt = get_str("accessJwt").ok_or(ClientFailure::ResponseShape {
        detail: "missing session accessJwt",
        source: None,
    })?;
    let refresh_jwt = get_str("refreshJwt");
    Ok(Session {
        did,
        handle,
        access_jwt,
        refresh_jwt,
    })
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn current_utc_rfc3339() -> String {
    let total_secs = current_unix_seconds() as i64;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn select_route_for_distinguishes_all_three_session_presence_states() {
        let policy = crate::ExecutionPolicy::new().unwrap();

        let anon_public = select_route_for(
            &policy,
            "com.atproto.identity.resolveHandle",
            SessionPresence::Anonymous,
        )
        .unwrap();
        assert_eq!(anon_public.0, RouteAuthority::Anonymous);

        assert!(matches!(
            select_route_for(
                &policy,
                "com.atproto.repo.createRecord",
                SessionPresence::Anonymous,
            ),
            Err(ClientFailure::MissingSession(_))
        ));

        let access_record = select_route_for(
            &policy,
            "com.atproto.repo.createRecord",
            SessionPresence::AccessOnly,
        )
        .unwrap();
        assert_eq!(access_record.0, RouteAuthority::Access);

        assert!(matches!(
            select_route_for(
                &policy,
                "com.atproto.server.refreshSession",
                SessionPresence::AccessOnly,
            ),
            Err(ClientFailure::MissingSession(_))
        ));

        let with_refresh = select_route_for(
            &policy,
            "com.atproto.server.refreshSession",
            SessionPresence::WithRefresh,
        )
        .unwrap();
        assert_eq!(with_refresh.0, RouteAuthority::Refresh);
    }

    #[test]
    fn client_failure_source_chains_to_underlying_causes() {
        let sdk_err = ClientFailure::Sdk(crate::client::SdkFailure::new(
            "com.atproto.server.getSession",
            crate::client::ExecutionPhase::Context,
            crate::client::SdkFailureKind::Policy,
            crate::client::SdkCause::Policy(crate::execution_policy::PolicyFailure::Origin),
        ));
        let hop1 = sdk_err.source().expect("SdkFailure");
        assert!(hop1.downcast_ref::<SdkFailure>().is_some());
        let hop2 = hop1.source().expect("SdkCause");
        assert!(hop2.downcast_ref::<crate::client::SdkCause>().is_some());
        let hop3 = hop2.source().expect("PolicyFailure");
        assert_eq!(
            hop3.downcast_ref::<crate::execution_policy::PolicyFailure>(),
            Some(&crate::execution_policy::PolicyFailure::Origin)
        );

        let client = AtprotoClient::new("http://127.0.0.1:9")
            .unwrap()
            .with_bearer("not-a-did", "alice.test", "access-tok");
        let invalid_session = client.stored_session("test").unwrap_err();
        assert!(invalid_session
            .source()
            .and_then(|e| e.downcast_ref::<neco_atproto_core::DidError>())
            .is_some());
    }
}
