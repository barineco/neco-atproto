pub use crate::goals_generated::{
    admit_recipe, resolve_catalog_json, GoalDeclaredFailure, GoalExecutionFailure, GoalId,
    GoalInput, GoalValue, RecipeId, SessionValue,
};
use crate::{
    client::{wrap_refresh_sdk_failure, BinaryOutput, RefreshFailureOutcome},
    credentials::{RefreshState, SessionCredential, StoredSession},
    lexicon::{self, WireValue},
    oauth::{
        self,
        slot::{
            ConsumeOutcome, ConsumePurpose, ConsumeRejection, Occupant, RefreshConsumer,
            RefreshGrant, RefreshLockGuard, SessionRevision, Versioned,
        },
        store::{NonceKey, OAuthSessionStore, OAuthStoreFailure, PendingKey},
        values::DpopNonce,
    },
    refresh_exchange::{ExchangeOperation, NotSentCause, NotSentFailure},
    Client, ExecutionContext, ExecutionEvidence, ExecutionPhase, OperationSelection, PolicyFailure,
    RouteSelection, SdkFailure, SdkFailureKind, ServiceCredential, ServiceTokenPurpose,
    SessionTokenPurpose, TypedOperationResponse,
};
use neco_atproto_xrpc::OperationExecutor;
use necoherence::{
    exact_json::JsonValue, semantic_codegen_runtime as rt,
    signature_admission::CheckedSignatureGeneration,
};
use std::{collections::BTreeMap, fmt};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipeSelection {
    Explicit(RecipeId),
    RequireUnique,
}
#[derive(Default, Clone)]
pub struct GoalInputs {
    values: BTreeMap<(RecipeId, String), GoalInput>,
}
impl GoalInputs {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn insert(
        &mut self,
        recipe: RecipeId,
        port: impl Into<String>,
        value: GoalInput,
    ) -> Option<GoalInput> {
        self.values.insert((recipe, port.into()), value)
    }
    pub fn get(&self, recipe: RecipeId, port: &str) -> Option<&GoalInput> {
        self.values.get(&(recipe, port.into()))
    }
}
pub struct GoalRequest {
    pub goal: GoalId,
    pub recipe: RecipeSelection,
    pub inputs: GoalInputs,
}
pub enum GoalOutcome {
    Completed(GoalResponse),
    NeedsInput(GoalNeedsInput),
    Failed(GoalFailure),
}
pub struct GoalResponse {
    pub goal: GoalId,
    pub recipe: RecipeId,
    pub value: GoalValue,
    pub receipts: Vec<SuccessReceipt>,
    pub effects: Vec<GoalEffect>,
}
#[derive(Debug)]
pub struct GoalNeedsInput {
    pub goal: GoalId,
    pub candidates: Vec<RecipeRequirements>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityKind {
    Anonymous,
    Bearer,
    OAuthDpop,
    Service,
}
#[derive(Debug, PartialEq, Eq)]
pub enum GoalRequirement {
    Port(&'static str),
    Site(&'static str),
    Session,
    ServiceCredential,
    VideoContract,
    MediaType(&'static str),
    RequiresBearerRefresh { observed: AuthorityKind },
}
#[derive(Debug)]
pub struct RecipeRequirements {
    pub recipe: RecipeId,
    pub missing: Vec<GoalRequirement>,
}
#[derive(Clone, Copy, Debug)]
pub struct PortRequirement {
    pub id: &'static str,
    pub type_id: &'static str,
    pub ownership: PortOwnership,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortOwnership {
    Caller,
    SelectedSession,
    VideoAcquisition,
}
#[derive(Clone, Copy, Debug)]
pub struct RecipeSite {
    pub id: &'static str,
    pub operation: &'static str,
}
pub(crate) struct RecipeDescriptor {
    pub ports: &'static [PortRequirement],
    pub sites: &'static [RecipeSite],
    pub installs_session: bool,
    pub acquires_service: bool,
    pub refresh: bool,
    pub video: bool,
    pub binary_sites: &'static [&'static str],
}
impl RecipeId {
    pub fn sites(self) -> &'static [RecipeSite] {
        self.descriptor().sites
    }
    pub fn ports(self) -> &'static [PortRequirement] {
        self.descriptor().ports
    }
    pub fn installs_session(self) -> bool {
        self.descriptor().installs_session
    }
}
pub enum GoalValueView<'v> {
    Json(String),
    Binary(&'v BinaryOutput),
    Session {
        did: Option<String>,
        handle: Option<String>,
    },
}
impl SessionValue {
    pub(crate) fn view(&self) -> GoalValueView<'_> {
        let (did, handle) = match self {
            Self::Acquired(output) => (&output.did, &output.handle),
            Self::Refreshed(output) => (&output.did, &output.handle),
        };
        GoalValueView::Session {
            did: Some(did.clone()),
            handle: Some(handle.clone()),
        }
    }
}
pub(crate) fn json_view(
    value: JsonValue,
) -> Result<GoalValueView<'static>, crate::adapter::AdapterRuntimeFailure> {
    if let JsonValue::Obj(members) = &value {
        if members
            .iter()
            .any(|(name, _)| name == "accessJwt" || name == "refreshJwt")
        {
            let field = |key: &str| {
                members
                    .iter()
                    .find(|(name, _)| name == key)
                    .and_then(|(_, value)| match value {
                        JsonValue::Str(text) => Some(text.clone()),
                        _ => None,
                    })
            };
            return Ok(GoalValueView::Session {
                did: field("did"),
                handle: field("handle"),
            });
        }
    }
    Ok(GoalValueView::Json(
        rt::encode_json(&value).map_err(crate::adapter::AdapterRuntimeFailure::Number)?,
    ))
}

enum SiteAuthority<'a> {
    Anonymous(&'a mut dyn OperationExecutor),
    Bearer(&'a mut dyn OperationExecutor, SessionTokenPurpose),
    OAuth {
        http: &'a mut oauth::OAuthHttpClient,
        control: oauth::OAuthExecutionControl,
    },
    Service(&'a mut dyn OperationExecutor),
}
pub struct GoalSite<'a> {
    route: RouteSelection,
    authority: SiteAuthority<'a>,
    media_type: Option<String>,
}
impl<'a> GoalSite<'a> {
    pub fn anonymous(
        route: RouteSelection,
        executor: &'a mut dyn OperationExecutor,
    ) -> Result<Self, SdkFailure> {
        ExecutionContext::anonymous(route.clone(), executor)?;
        Ok(Self {
            route,
            authority: SiteAuthority::Anonymous(executor),
            media_type: None,
        })
    }
    pub fn bearer(
        route: RouteSelection,
        executor: &'a mut dyn OperationExecutor,
        purpose: SessionTokenPurpose,
    ) -> Result<Self, SdkFailure> {
        ExecutionContext::anonymous(route.clone(), executor)?;
        Ok(Self {
            route,
            authority: SiteAuthority::Bearer(executor, purpose),
            media_type: None,
        })
    }
    pub fn oauth(
        route: RouteSelection,
        http: &'a mut oauth::OAuthHttpClient,
        control: oauth::OAuthExecutionControl,
    ) -> Result<Self, SdkFailure> {
        oauth::metadata::ServerOrigin::parse(http.network(), route.origin().as_url().as_str())
            .map_err(|cause| {
                let mut failure = oauth::values::invalid(oauth::OAuthPredicate::Resource);
                failure.cause.metadata_condition = Some(cause.field);
                SdkFailure::new(
                    "",
                    ExecutionPhase::Context,
                    SdkFailureKind::Policy,
                    crate::SdkCause::OAuth(failure),
                )
            })?;
        Ok(Self {
            route,
            authority: SiteAuthority::OAuth { http, control },
            media_type: None,
        })
    }
    pub fn service(
        route: RouteSelection,
        executor: &'a mut dyn OperationExecutor,
    ) -> Result<Self, SdkFailure> {
        ExecutionContext::anonymous(route.clone(), executor)?;
        Ok(Self {
            route,
            authority: SiteAuthority::Service(executor),
            media_type: None,
        })
    }
    pub fn with_media_type(mut self, media_type: impl Into<String>) -> Self {
        self.media_type = Some(media_type.into());
        self
    }
    pub fn authority_kind(&self) -> AuthorityKind {
        match self.authority {
            SiteAuthority::Anonymous(_) => AuthorityKind::Anonymous,
            SiteAuthority::Bearer(..) => AuthorityKind::Bearer,
            SiteAuthority::OAuth { .. } => AuthorityKind::OAuthDpop,
            SiteAuthority::Service(_) => AuthorityKind::Service,
        }
    }
}
pub enum VideoContract {
    Lexicon {
        purpose: ServiceTokenPurpose,
        recipient: neco_atproto_xrpc::XrpcOrigin,
    },
    BlueskyVideoUpload {
        name: String,
    },
}
pub enum SiteOutcome<'a> {
    Installed(StoredSession),
    Cleared,
    Failed(Option<&'a RefreshFailureOutcome>),
}
pub trait SiteBoundary {
    fn before_refresh_site(
        &mut self,
        recipe: RecipeId,
        site: &'static str,
        session: &mut Option<StoredSession>,
    ) -> Result<&RefreshGrant, GoalProviderFailure>;
    fn finish_site(
        &mut self,
        recipe: RecipeId,
        site: &'static str,
        outcome: SiteOutcome<'_>,
        session: &mut Option<StoredSession>,
    ) -> Result<(), GoalProviderFailure>;
    fn oauth_store(&mut self) -> Option<&mut dyn OAuthSessionStore>;
}
struct MemorySlotStore {
    active: Versioned<Occupant>,
}
impl Default for MemorySlotStore {
    fn default() -> Self {
        Self {
            active: Versioned::new(SessionRevision::new(1, 1), Occupant::Vacant),
        }
    }
}
impl OAuthSessionStore for MemorySlotStore {
    fn load(
        &mut self,
        _: &PendingKey,
    ) -> Result<Option<oauth::OAuthStoredBytes>, OAuthStoreFailure> {
        Ok(None)
    }
    fn save(
        &mut self,
        _: &PendingKey,
        _: &oauth::OAuthStoredBytes,
    ) -> Result<(), OAuthStoreFailure> {
        Ok(())
    }
    fn remove(&mut self, _: &PendingKey) -> Result<(), OAuthStoreFailure> {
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
    fn lock_refresh(
        &mut self,
        _: std::time::Duration,
    ) -> Result<RefreshLockGuard, OAuthStoreFailure> {
        Ok(RefreshLockGuard::new(|| {}))
    }
    fn read_nonce(&mut self, _: &NonceKey) -> Result<Option<DpopNonce>, OAuthStoreFailure> {
        Ok(None)
    }
    fn write_nonce(&mut self, _: &NonceKey, _: &DpopNonce) -> Result<(), OAuthStoreFailure> {
        Ok(())
    }
}
#[derive(Default)]
pub struct InMemorySiteBoundary<'a> {
    store: MemorySlotStore,
    active_grant: Option<RefreshGrant>,
    oauth_store: Option<&'a mut dyn OAuthSessionStore>,
}
impl<'a> InMemorySiteBoundary<'a> {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_oauth_store(oauth_store: &'a mut dyn OAuthSessionStore) -> Self {
        Self {
            store: MemorySlotStore::default(),
            active_grant: None,
            oauth_store: Some(oauth_store),
        }
    }
    fn sync_session(&self, session: &mut Option<StoredSession>) {
        *session = match &self.store.active.value {
            Occupant::Vacant => None,
            Occupant::Session(s) => Some(s.clone()),
        };
    }
}
impl SiteBoundary for InMemorySiteBoundary<'_> {
    fn before_refresh_site(
        &mut self,
        _recipe: RecipeId,
        site: &'static str,
        session: &mut Option<StoredSession>,
    ) -> Result<&RefreshGrant, GoalProviderFailure> {
        let Some(current) = session.clone() else {
            return Err(GoalProviderFailure::Binding(
                GoalBindingFailure::MissingSession,
            ));
        };
        match current.refresh_state() {
            RefreshState::Available(_) => {}
            RefreshState::Unavailable => {
                return Err(GoalProviderFailure::Binding(
                    GoalBindingFailure::MissingRefreshToken(site),
                ));
            }
            RefreshState::Consumed => {
                return Err(GoalProviderFailure::Binding(
                    GoalBindingFailure::RefreshConsumed(site),
                ));
            }
        }
        let rev = self.store.active.revision;
        self.store.active = Versioned::new(rev, Occupant::Session(current));
        let outcome = self
            .store
            .consume(
                rev,
                ConsumePurpose::Refresh,
                std::time::Duration::from_secs(30),
            )
            .map_err(GoalProviderFailure::Store)?;
        let grant = match outcome {
            ConsumeOutcome::Grant(grant) => grant,
            ConsumeOutcome::Rejected(ConsumeRejection::MissingSession) => {
                return Err(GoalProviderFailure::Binding(
                    GoalBindingFailure::MissingSession,
                ));
            }
            ConsumeOutcome::Rejected(ConsumeRejection::MissingRefreshToken) => {
                return Err(GoalProviderFailure::Binding(
                    GoalBindingFailure::MissingRefreshToken(site),
                ));
            }
            ConsumeOutcome::Rejected(ConsumeRejection::RefreshConsumed) => {
                return Err(GoalProviderFailure::Binding(
                    GoalBindingFailure::RefreshConsumed(site),
                ));
            }
            ConsumeOutcome::Rejected(ConsumeRejection::Superseded { expected, found }) => {
                return Err(GoalProviderFailure::Store(OAuthStoreFailure::superseded(
                    expected, found,
                )));
            }
            ConsumeOutcome::AlreadyRefreshed(_) | ConsumeOutcome::Cleared(_) => {
                return Err(GoalProviderFailure::Binding(
                    GoalBindingFailure::MissingSite(site),
                ));
            }
        };
        self.sync_session(session);
        self.active_grant = Some(grant);
        self.active_grant
            .as_ref()
            .ok_or(GoalProviderFailure::Binding(
                GoalBindingFailure::MissingSite(site),
            ))
    }
    fn finish_site(
        &mut self,
        _recipe: RecipeId,
        _site: &'static str,
        outcome: SiteOutcome<'_>,
        session: &mut Option<StoredSession>,
    ) -> Result<(), GoalProviderFailure> {
        match outcome {
            SiteOutcome::Installed(next) => {
                if let Some(grant) = self.active_grant.take() {
                    grant
                        .complete(&mut self.store, Occupant::Session(next))
                        .map_err(GoalProviderFailure::Store)?;
                } else {
                    let rev = self.store.active.revision;
                    self.store
                        .replace_active(rev, Occupant::Session(next))
                        .map_err(GoalProviderFailure::Store)?;
                }
                self.sync_session(session);
            }
            SiteOutcome::Cleared => {
                if let Some(grant) = self.active_grant.take() {
                    grant
                        .complete_clear(&mut self.store)
                        .map_err(GoalProviderFailure::Store)?;
                } else {
                    let rev = self.store.active.revision;
                    self.store
                        .clear_active(rev)
                        .map_err(GoalProviderFailure::Store)?;
                }
                self.sync_session(session);
            }
            SiteOutcome::Failed(Some(RefreshFailureOutcome::NotSent(_))) => {
                if let Some(grant) = self.active_grant.take() {
                    grant
                        .restore(&mut self.store)
                        .map_err(GoalProviderFailure::Store)?;
                    self.sync_session(session);
                }
            }
            SiteOutcome::Failed(_) => {
                drop(self.active_grant.take());
                self.sync_session(session);
            }
        }
        Ok(())
    }
    fn oauth_store(&mut self) -> Option<&mut dyn OAuthSessionStore> {
        match &mut self.oauth_store {
            Some(store) => Some(&mut **store),
            None => None,
        }
    }
}
pub struct GoalExecution<'a> {
    sites: BTreeMap<(RecipeId, String), GoalSite<'a>>,
    pub session: &'a mut Option<StoredSession>,
    pub service: &'a mut Option<ServiceCredential>,
    boundary: &'a mut dyn SiteBoundary,
    pub now_seconds: u64,
    pub video: Option<VideoContract>,
}
impl<'a> GoalExecution<'a> {
    pub fn new(
        session: &'a mut Option<StoredSession>,
        service: &'a mut Option<ServiceCredential>,
        boundary: &'a mut dyn SiteBoundary,
        now_seconds: u64,
    ) -> Self {
        Self {
            sites: BTreeMap::new(),
            session,
            service,
            boundary,
            now_seconds,
            video: None,
        }
    }
    pub fn bind(
        &mut self,
        recipe: RecipeId,
        site: impl Into<String>,
        binding: GoalSite<'a>,
    ) -> Option<GoalSite<'a>> {
        self.sites.insert((recipe, site.into()), binding)
    }
    fn site(&self, recipe: RecipeId, site: &str) -> Option<&GoalSite<'a>> {
        self.sites.get(&(recipe, site.into()))
    }
    fn session_kind(&self) -> Option<AuthorityKind> {
        self.session
            .as_ref()
            .map(|session| match session.credential() {
                SessionCredential::Bearer(_) => AuthorityKind::Bearer,
                SessionCredential::OAuthDpop(_) => AuthorityKind::OAuthDpop,
            })
    }
}

pub struct SuccessReceipt {
    pub recipe: RecipeId,
    pub site: &'static str,
    pub outcome: &'static str,
    pub output_port: &'static str,
    pub selection: OperationSelection,
    pub operation_identity: String,
    pub http: neco_atproto_xrpc::XrpcResponse,
    pub execution: ExecutionEvidence,
    pub media_type: Option<String>,
}
impl fmt::Debug for SuccessReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuccessReceipt")
            .field("recipe", &self.recipe)
            .field("site", &self.site)
            .field("outcome", &self.outcome)
            .field("output_port", &self.output_port)
            .field("selection", &self.selection)
            .finish()
    }
}
#[derive(Debug)]
pub enum GoalEffect {
    SessionInstalled { site: &'static str },
    SessionRefreshed { site: &'static str },
    SessionCleared { site: &'static str },
    ServiceAcquired { site: &'static str },
}
pub enum GoalProviderFailure {
    Sdk(SdkFailure),
    Credential(oauth::OAuthFailure),
    Store(OAuthStoreFailure),
    Policy(PolicyFailure),
    PolicyCause {
        policy: PolicyFailure,
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
    Binding(GoalBindingFailure),
    Receipt {
        site: &'static str,
    },
}
pub enum GoalBindingFailure {
    MissingSite(&'static str),
    MissingSession,
    MissingRefreshToken(&'static str),
    RefreshConsumed(&'static str),
    EffectWithoutSession(&'static str),
    MissingService,
    MissingVideoContract,
    MissingMediaType(&'static str),
    Native(rt::RuntimeFailure),
    NativeNumber(rt::NumberFailure),
    CredentialField(&'static str),
    CredentialFieldSource {
        field: &'static str,
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },
}
impl fmt::Debug for GoalProviderFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sdk(_) => "Sdk",
            Self::Credential(_) => "Credential",
            Self::Store(_) => "Store",
            Self::Policy(_) | Self::PolicyCause { .. } => "Policy",
            Self::Binding(_) => "Binding",
            Self::Receipt { .. } => "Receipt",
        })
    }
}
impl fmt::Display for GoalProviderFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sdk(cause) => write!(f, "SDK {cause}"),
            Self::Credential(_) => f.write_str("credential"),
            Self::Store(cause) => write!(f, "store: {cause}"),
            Self::Policy(cause) => write!(f, "policy {cause:?}"),
            Self::PolicyCause { policy, source } => write!(f, "policy {policy:?}: {source}"),
            Self::Binding(GoalBindingFailure::MissingSite(site)) => {
                write!(f, "missing site {site}")
            }
            Self::Binding(GoalBindingFailure::MissingMediaType(site)) => {
                write!(f, "missing media type for site {site}")
            }
            Self::Binding(GoalBindingFailure::MissingRefreshToken(site)) => {
                write!(f, "missing refresh token for site {site}")
            }
            Self::Binding(GoalBindingFailure::RefreshConsumed(site)) => {
                write!(f, "refresh token already consumed for site {site}")
            }
            Self::Binding(GoalBindingFailure::EffectWithoutSession(site)) => {
                write!(f, "effect at site {site} requires an active session")
            }
            Self::Binding(GoalBindingFailure::CredentialField(field)) => {
                write!(f, "credential field {field}")
            }
            Self::Binding(GoalBindingFailure::CredentialFieldSource { field, source }) => {
                write!(f, "credential field {field}: {source}")
            }
            Self::Binding(GoalBindingFailure::MissingSession) => f.write_str("missing session"),
            Self::Binding(GoalBindingFailure::MissingService) => {
                f.write_str("missing service credential")
            }
            Self::Binding(GoalBindingFailure::MissingVideoContract) => {
                f.write_str("missing video contract")
            }
            Self::Binding(GoalBindingFailure::Native(_))
            | Self::Binding(GoalBindingFailure::NativeNumber(_)) => f.write_str("native value"),
            Self::Receipt { site } => write!(f, "missing receipt for site {site}"),
        }
    }
}
impl std::error::Error for GoalProviderFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sdk(cause) => Some(cause),
            Self::Credential(cause) => Some(cause),
            Self::Store(cause) => Some(cause),
            Self::PolicyCause { source, .. } => Some(source.as_ref()),
            Self::Binding(GoalBindingFailure::Native(cause)) => Some(cause),
            Self::Binding(GoalBindingFailure::NativeNumber(cause)) => Some(cause),
            Self::Binding(GoalBindingFailure::CredentialFieldSource { source, .. }) => {
                Some(source.as_ref())
            }
            _ => None,
        }
    }
}
#[derive(Debug)]
pub enum GoalSelectionFailure {
    RecipeGoalMismatch,
    AmbiguousRecipe {
        ready: Vec<RecipeId>,
    },
    IncompatibleAuthority {
        observed: AuthorityKind,
    },
    UnknownPort {
        recipe: RecipeId,
        port: String,
    },
    InputType {
        recipe: RecipeId,
        port: String,
        expected: &'static str,
        observed: &'static str,
    },
}
pub enum GoalFailureCause {
    Preparation(crate::adapter::AdapterLoadFailure),
    Input {
        recipe: RecipeId,
        port: String,
        cause: crate::adapter::AdapterRuntimeFailure,
    },
    Selection(GoalSelectionFailure),
    Execution(GoalExecutionFailure),
    Declared(GoalDeclaredFailure),
    Provider(GoalProviderFailure),
    Output(crate::adapter::AdapterRuntimeFailure),
}
impl fmt::Debug for GoalFailureCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Preparation(_) => "Preparation",
            Self::Input { .. } => "Input",
            Self::Selection(_) => "Selection",
            Self::Execution(_) => "Execution",
            Self::Declared(_) => "Declared",
            Self::Provider(_) => "Provider",
            Self::Output(_) => "Output",
        })
    }
}
pub struct GoalFailure {
    pub goal: Option<GoalId>,
    pub recipe: Option<RecipeId>,
    cause: GoalFailureCause,
    receipts: Vec<SuccessReceipt>,
    effects: Vec<GoalEffect>,
}
impl GoalFailure {
    pub fn cause(&self) -> &GoalFailureCause {
        &self.cause
    }
    pub fn receipts(&self) -> &[SuccessReceipt] {
        &self.receipts
    }
    pub fn effects(&self) -> &[GoalEffect] {
        &self.effects
    }
}
impl fmt::Debug for GoalFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoalFailure")
            .field("goal", &self.goal)
            .field("recipe", &self.recipe)
            .field("cause", &self.cause)
            .finish()
    }
}
impl fmt::Display for GoalFailureCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Preparation(_) => f.write_str("preparation"),
            Self::Input {
                recipe,
                port,
                cause,
            } => write!(f, "input {}:{port} rejected: {cause}", recipe.as_str()),
            Self::Selection(GoalSelectionFailure::RecipeGoalMismatch) => {
                f.write_str("recipe belongs to another goal")
            }
            Self::Selection(GoalSelectionFailure::AmbiguousRecipe { ready }) => write!(
                f,
                "ambiguous recipe: {}",
                ready
                    .iter()
                    .map(|recipe| recipe.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::Selection(GoalSelectionFailure::IncompatibleAuthority { observed }) => {
                write!(f, "incompatible authority {observed:?}")
            }
            Self::Selection(GoalSelectionFailure::UnknownPort { recipe, port }) => {
                write!(f, "unknown port {}:{port}", recipe.as_str())
            }
            Self::Selection(GoalSelectionFailure::InputType {
                recipe,
                port,
                expected,
                observed,
            }) => write!(
                f,
                "input {}:{port} expects {expected}, observed {observed}",
                recipe.as_str()
            ),
            Self::Execution(cause) => match cause.provider() {
                Some(provider) => write!(f, "execution: {provider}"),
                None => f.write_str("execution runtime"),
            },
            Self::Declared(_) => f.write_str("declared failure outcome"),
            Self::Provider(cause) => write!(f, "provider: {cause}"),
            Self::Output(cause) => write!(f, "output encoding: {cause}"),
        }
    }
}
impl fmt::Display for GoalFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.goal, self.recipe) {
            (Some(goal), Some(recipe)) => write!(
                f,
                "goal {} recipe {}: {}",
                goal.as_str(),
                recipe.as_str(),
                self.cause
            ),
            (Some(goal), None) => write!(f, "goal {}: {}", goal.as_str(), self.cause),
            _ => write!(f, "goal: {}", self.cause),
        }
    }
}
impl std::error::Error for GoalFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            GoalFailureCause::Preparation(cause) => Some(cause),
            GoalFailureCause::Input { cause, .. } => Some(cause),
            GoalFailureCause::Output(cause) => Some(cause),
            GoalFailureCause::Provider(cause) => Some(cause),
            GoalFailureCause::Execution(cause) => cause.provider().map(|cause| cause as _),
            GoalFailureCause::Selection(_) | GoalFailureCause::Declared(_) => None,
        }
    }
}

pub struct GoalEngine<'a> {
    client: &'a Client,
    generation: CheckedSignatureGeneration,
}
impl<'a> GoalEngine<'a> {
    pub fn new(client: &'a Client) -> Result<Self, GoalFailure> {
        let generation = crate::adapter::initialize()
            .map_err(|cause| GoalFailure {
                goal: None,
                recipe: None,
                cause: GoalFailureCause::Preparation(cause),
                receipts: Vec::new(),
                effects: Vec::new(),
            })?
            .into_generation();
        Ok(Self { client, generation })
    }
    pub fn input_json(
        &self,
        recipe: RecipeId,
        port: &str,
        text: &str,
    ) -> Result<GoalInput, GoalFailure> {
        let required = caller_port(recipe, port)?;
        let cx = lexicon::initialize(&self.generation).map_err(|cause| {
            input_failure(
                recipe,
                port,
                crate::adapter::AdapterRuntimeFailure::Basis(cause),
            )
        })?;
        let reference = type_reference(&self.generation, required.type_id).map_err(|cause| {
            input_failure(
                recipe,
                port,
                crate::adapter::AdapterRuntimeFailure::Runtime(cause),
            )
        })?;
        match GoalInput::from_json(required.type_id, &cx, &self.generation, reference, text) {
            Some(result) => result.map_err(|cause| input_failure(recipe, port, cause)),
            None => Err(selection_failure(
                recipe,
                GoalSelectionFailure::InputType {
                    recipe,
                    port: port.into(),
                    expected: required.type_id,
                    observed: "json",
                },
            )),
        }
    }
    pub fn input_bytes(
        &self,
        recipe: RecipeId,
        port: &str,
        bytes: Vec<u8>,
    ) -> Result<GoalInput, GoalFailure> {
        let required = caller_port(recipe, port)?;
        GoalInput::from_bytes(required.type_id, bytes).ok_or_else(|| {
            selection_failure(
                recipe,
                GoalSelectionFailure::InputType {
                    recipe,
                    port: port.into(),
                    expected: required.type_id,
                    observed: "bytes",
                },
            )
        })
    }
    pub fn value_json<'v>(&self, value: &'v GoalValue) -> Result<GoalValueView<'v>, GoalFailure> {
        let cx = lexicon::initialize(&self.generation).map_err(|cause| GoalFailure {
            goal: None,
            recipe: None,
            cause: GoalFailureCause::Output(crate::adapter::AdapterRuntimeFailure::Basis(cause)),
            receipts: Vec::new(),
            effects: Vec::new(),
        })?;
        value.view(&cx).map_err(|cause| GoalFailure {
            goal: None,
            recipe: None,
            cause: GoalFailureCause::Output(cause),
            receipts: Vec::new(),
            effects: Vec::new(),
        })
    }
    pub fn execute(&self, request: GoalRequest, effects: &mut GoalExecution<'_>) -> GoalOutcome {
        let goal = request.goal;
        let selected = match request.recipe {
            RecipeSelection::Explicit(recipe) => Some(recipe),
            RecipeSelection::RequireUnique => None,
        };
        let early = |cause| {
            GoalOutcome::Failed(GoalFailure {
                goal: Some(goal),
                recipe: selected,
                cause,
                receipts: Vec::new(),
                effects: Vec::new(),
            })
        };
        if selected.is_some_and(|recipe| recipe.goal() != goal) {
            return early(GoalFailureCause::Selection(
                GoalSelectionFailure::RecipeGoalMismatch,
            ));
        }
        let cx = match lexicon::initialize(&self.generation) {
            Ok(cx) => cx,
            Err(cause) => {
                return early(GoalFailureCause::Preparation(
                    crate::adapter::AdapterLoadFailure::Basis(cause),
                ))
            }
        };
        let mut inputs = GoalInputs::new();
        for ((recipe, port), input) in request.inputs.values {
            if recipe.goal() != goal {
                return early(GoalFailureCause::Selection(
                    GoalSelectionFailure::UnknownPort { recipe, port },
                ));
            }
            let Some(required) = recipe
                .descriptor()
                .ports
                .iter()
                .find(|required| required.id == port)
            else {
                return early(GoalFailureCause::Selection(
                    GoalSelectionFailure::UnknownPort { recipe, port },
                ));
            };
            if required.ownership == PortOwnership::SelectedSession
                || (required.ownership == PortOwnership::VideoAcquisition
                    && matches!(
                        effects.video,
                        Some(VideoContract::BlueskyVideoUpload { .. })
                    ))
            {
                return early(GoalFailureCause::Selection(
                    GoalSelectionFailure::UnknownPort { recipe, port },
                ));
            }
            if required.type_id != input.type_id() {
                return early(GoalFailureCause::Selection(
                    GoalSelectionFailure::InputType {
                        recipe,
                        port,
                        expected: required.type_id,
                        observed: input.type_id(),
                    },
                ));
            }
            let input = match input.admit(&cx, &self.generation) {
                Ok(value) => value,
                Err(cause) => {
                    return early(GoalFailureCause::Input {
                        recipe,
                        port,
                        cause,
                    })
                }
            };
            inputs.insert(recipe, port, input);
        }
        let candidates = match selected {
            Some(recipe) => vec![recipe],
            None => goal.recipes().to_vec(),
        };
        let mut requirements = Vec::new();
        let mut ready = Vec::new();
        for recipe in candidates {
            let descriptor = recipe.descriptor();
            let mut missing = Vec::new();
            if descriptor.refresh {
                let observed = effects.session_kind().or_else(|| {
                    descriptor
                        .sites
                        .first()
                        .and_then(|site| effects.site(recipe, site.id))
                        .map(GoalSite::authority_kind)
                });
                if observed == Some(AuthorityKind::OAuthDpop) {
                    if selected.is_some() {
                        return early(GoalFailureCause::Selection(
                            GoalSelectionFailure::IncompatibleAuthority {
                                observed: AuthorityKind::OAuthDpop,
                            },
                        ));
                    }
                    missing.push(GoalRequirement::RequiresBearerRefresh {
                        observed: AuthorityKind::OAuthDpop,
                    });
                }
            }
            for port in descriptor.ports {
                let supplied = match port.ownership {
                    PortOwnership::SelectedSession => effects.session.is_some(),
                    PortOwnership::VideoAcquisition
                        if matches!(
                            effects.video,
                            Some(VideoContract::BlueskyVideoUpload { .. })
                        ) =>
                    {
                        true
                    }
                    _ => inputs.get(recipe, port.id).is_some(),
                };
                if !supplied {
                    missing.push(if port.ownership == PortOwnership::SelectedSession {
                        GoalRequirement::Session
                    } else {
                        GoalRequirement::Port(port.id)
                    });
                }
            }
            for site in descriptor.sites.iter().map(|site| site.id) {
                match effects.site(recipe, site) {
                    None => missing.push(GoalRequirement::Site(site)),
                    Some(binding) => match binding.authority {
                        SiteAuthority::Bearer(..)
                            if effects.session.is_none() && !descriptor.installs_session =>
                        {
                            missing.push(GoalRequirement::Session)
                        }
                        SiteAuthority::Service(_)
                            if effects.service.is_none() && !descriptor.acquires_service =>
                        {
                            missing.push(GoalRequirement::ServiceCredential)
                        }
                        _ => {}
                    },
                }
            }
            if descriptor.video && effects.video.is_none() {
                missing.push(GoalRequirement::VideoContract);
            }
            let provider_upload = descriptor.video
                && matches!(
                    effects.video,
                    Some(VideoContract::BlueskyVideoUpload { .. })
                );
            for site in descriptor
                .binary_sites
                .iter()
                .copied()
                .filter(|_| !provider_upload)
            {
                if effects
                    .site(recipe, site)
                    .is_some_and(|binding| binding.media_type.is_none())
                {
                    missing.push(GoalRequirement::MediaType(site));
                }
            }
            if missing.is_empty() {
                ready.push(recipe);
            }
            requirements.push(RecipeRequirements { recipe, missing });
        }
        let recipe = match ready.as_slice() {
            [] => {
                return GoalOutcome::NeedsInput(GoalNeedsInput {
                    goal,
                    candidates: requirements,
                })
            }
            [recipe] => *recipe,
            _ => {
                return early(GoalFailureCause::Selection(
                    GoalSelectionFailure::AmbiguousRecipe { ready },
                ))
            }
        };
        let mut run = GoalRun {
            client: self.client,
            cx: &cx,
            generation: &self.generation,
            effects,
            receipts: Vec::new(),
            completed_effects: Vec::new(),
            video_binding: None,
        };
        if matches!(
            run.effects.video,
            Some(VideoContract::BlueskyVideoUpload { .. })
        ) && recipe.descriptor().video
        {
            let result = run
                .effects
                .site(recipe, "service-auth")
                .ok_or(GoalProviderFailure::Binding(
                    GoalBindingFailure::MissingSite("service-auth"),
                ))
                .and_then(|site| {
                    self.client
                        .bluesky_video_acquisition_binding(
                            site.route.origin(),
                            run.effects.now_seconds,
                        )
                        .map_err(GoalProviderFailure::Policy)
                });
            match result {
                Ok(binding) => run.video_binding = Some(binding),
                Err(cause) => {
                    return GoalOutcome::Failed(GoalFailure {
                        goal: Some(goal),
                        recipe: Some(recipe),
                        cause: GoalFailureCause::Provider(cause),
                        receipts: run.receipts,
                        effects: run.completed_effects,
                    })
                }
            }
        }
        match crate::goals_generated::execute(recipe, &inputs, &mut run) {
            Ok(value) => GoalOutcome::Completed(GoalResponse {
                goal,
                recipe,
                value,
                receipts: run.receipts,
                effects: run.completed_effects,
            }),
            Err(cause) => GoalOutcome::Failed(GoalFailure {
                goal: Some(goal),
                recipe: Some(recipe),
                cause,
                receipts: run.receipts,
                effects: run.completed_effects,
            }),
        }
    }
}

pub(crate) struct GoalRun<'r, 'e> {
    pub client: &'r Client,
    pub cx: &'r lexicon::Context<'r>,
    pub generation: &'r CheckedSignatureGeneration,
    pub effects: &'r mut GoalExecution<'e>,
    pub receipts: Vec<SuccessReceipt>,
    pub completed_effects: Vec<GoalEffect>,
    pub video_binding: Option<(
        crate::ServiceAudience,
        neco_atproto_core::Nsid,
        u64,
        ServiceTokenPurpose,
        neco_atproto_xrpc::XrpcOrigin,
    )>,
}
pub(crate) struct ServiceBinding {
    audience: crate::ServiceAudience,
    lxm: neco_atproto_core::Nsid,
    expires_at: u64,
    purpose: ServiceTokenPurpose,
    recipient: neco_atproto_xrpc::XrpcOrigin,
}
#[cold]
#[inline(never)]
fn refresh_context_failure(site: &'static str, sdk_failure: SdkFailure) -> SdkFailure {
    let op = if site == "delete" || site == "clear-session" {
        ExchangeOperation::DeleteSession
    } else {
        ExchangeOperation::RefreshSession
    };
    wrap_refresh_sdk_failure(
        sdk_failure,
        RefreshFailureOutcome::NotSent(NotSentFailure {
            operation: op,
            cause: NotSentCause::InvalidEndpoint,
        }),
    )
}
impl GoalRun<'_, '_> {
    pub fn invoke<T>(
        &mut self,
        recipe: RecipeId,
        site: &'static str,
        call: impl FnOnce(&Client, &mut ExecutionContext<'_>) -> Result<T, SdkFailure>,
    ) -> Result<T, GoalProviderFailure> {
        let mut output: Option<T> = None;
        let mut call_once = Some(call);
        self.invoke_raw(recipe, site, &mut |client, context| {
            if let Some(call) = call_once.take() {
                output = Some(call(client, context)?);
            }
            Ok(())
        })?;
        output.ok_or(GoalProviderFailure::Binding(
            GoalBindingFailure::MissingSite(site),
        ))
    }

    #[inline(never)]
    fn invoke_raw(
        &mut self,
        recipe: RecipeId,
        site: &'static str,
        call: &mut dyn FnMut(&Client, &mut ExecutionContext<'_>) -> Result<(), SdkFailure>,
    ) -> Result<(), GoalProviderFailure> {
        let binding = self.effects.sites.get_mut(&(recipe, site.into())).ok_or(
            GoalProviderFailure::Binding(GoalBindingFailure::MissingSite(site)),
        )?;
        let is_bearer_refresh = matches!(
            binding.authority,
            SiteAuthority::Bearer(_, SessionTokenPurpose::Refresh)
        );
        let result = match &mut binding.authority {
            SiteAuthority::Anonymous(executor) => {
                let mut context = ExecutionContext::anonymous(binding.route.clone(), *executor)
                    .map_err(GoalProviderFailure::Sdk)?;
                call(self.client, &mut context)
            }
            SiteAuthority::Bearer(executor, SessionTokenPurpose::Access) => {
                let session = self
                    .effects
                    .session
                    .as_ref()
                    .ok_or(GoalProviderFailure::Binding(
                        GoalBindingFailure::MissingSession,
                    ))?;
                let mut context =
                    ExecutionContext::bearer(binding.route.clone(), *executor, session)
                        .map_err(GoalProviderFailure::Sdk)?;
                call(self.client, &mut context)
            }
            SiteAuthority::Bearer(executor, SessionTokenPurpose::Refresh) => {
                let grant = self.effects.boundary.before_refresh_site(
                    recipe,
                    site,
                    self.effects.session,
                )?;
                match ExecutionContext::bearer_refresh(binding.route.clone(), *executor, grant) {
                    Ok(mut context) => call(self.client, &mut context),
                    Err(sdk_failure) => Err(refresh_context_failure(site, sdk_failure)),
                }
            }
            SiteAuthority::OAuth { http, control } => {
                let store =
                    self.effects
                        .boundary
                        .oauth_store()
                        .ok_or(GoalProviderFailure::Binding(
                            GoalBindingFailure::MissingSession,
                        ))?;
                let mut context =
                    ExecutionContext::oauth(binding.route.clone(), http, store, control.clone())
                        .map_err(GoalProviderFailure::Sdk)?;
                call(self.client, &mut context)
            }
            SiteAuthority::Service(executor) => {
                let service = self
                    .effects
                    .service
                    .as_ref()
                    .ok_or(GoalProviderFailure::Binding(
                        GoalBindingFailure::MissingService,
                    ))?;
                let mut context = ExecutionContext::service(
                    binding.route.clone(),
                    *executor,
                    service,
                    self.effects.now_seconds,
                )
                .map_err(GoalProviderFailure::Sdk)?;
                call(self.client, &mut context)
            }
        };
        match result {
            Ok(()) => Ok(()),
            Err(sdk_failure) => {
                if is_bearer_refresh {
                    let outcome = sdk_failure.refresh_outcome().copied();
                    self.effects.boundary.finish_site(
                        recipe,
                        site,
                        SiteOutcome::Failed(outcome.as_ref()),
                        self.effects.session,
                    )?;
                }
                Err(GoalProviderFailure::Sdk(sdk_failure))
            }
        }
    }
    pub fn receipt<T>(
        &mut self,
        recipe: RecipeId,
        site: &'static str,
        selection: OperationSelection,
        response: TypedOperationResponse<T>,
        media_type: Option<String>,
    ) -> T {
        self.receipts.push(SuccessReceipt {
            recipe,
            site,
            outcome: "success",
            output_port: "output",
            selection,
            operation_identity: response.operation_identity,
            http: response.http,
            execution: response.execution,
            media_type,
        });
        response.output
    }
    pub fn media_type(
        &self,
        recipe: RecipeId,
        site: &'static str,
    ) -> Result<String, GoalProviderFailure> {
        self.effects
            .site(recipe, site)
            .and_then(|binding| binding.media_type.clone())
            .ok_or(GoalProviderFailure::Binding(
                GoalBindingFailure::MissingMediaType(site),
            ))
    }
    pub fn source_media_type(
        &self,
        recipe: RecipeId,
        site: &'static str,
    ) -> Result<String, GoalFailureCause> {
        self.receipts
            .iter()
            .find(|receipt| {
                receipt.recipe == recipe
                    && receipt.site == site
                    && receipt.outcome == "success"
                    && receipt.output_port == "output"
            })
            .and_then(|receipt| receipt.media_type.clone())
            .ok_or(GoalFailureCause::Provider(GoalProviderFailure::Receipt {
                site,
            }))
    }
    pub fn install(
        &mut self,
        recipe: RecipeId,
        site: &'static str,
        did: &str,
        access: &str,
        refresh: &str,
        refreshing: bool,
    ) -> Result<(), GoalProviderFailure> {
        let did = neco_atproto_core::Did::new(did).map_err(|source| {
            GoalProviderFailure::Binding(GoalBindingFailure::CredentialFieldSource {
                field: "did",
                source: Box::new(source),
            })
        })?;
        let resource = crate::http_url::HttpUrl::from_url(
            self.effects
                .site(recipe, site)
                .ok_or(GoalProviderFailure::Binding(
                    GoalBindingFailure::MissingSite(site),
                ))?
                .route
                .origin()
                .as_url()
                .clone(),
        );
        let session =
            StoredSession::bearer(did, resource, access.to_owned(), Some(refresh.to_owned()))
                .map_err(GoalProviderFailure::Credential)?;
        self.effects.boundary.finish_site(
            recipe,
            site,
            SiteOutcome::Installed(session),
            self.effects.session,
        )?;
        self.completed_effects.push(if refreshing {
            GoalEffect::SessionRefreshed { site }
        } else {
            GoalEffect::SessionInstalled { site }
        });
        Ok(())
    }
    pub(crate) fn clear_session(
        &mut self,
        recipe: RecipeId,
        site: &'static str,
    ) -> Result<(), GoalProviderFailure> {
        self.effects.boundary.finish_site(
            recipe,
            site,
            SiteOutcome::Cleared,
            self.effects.session,
        )?;
        self.completed_effects
            .push(GoalEffect::SessionCleared { site });
        Ok(())
    }
    pub fn service_binding(
        &self,
        parameters: &lexicon::com_atproto_server_getServiceAuth__defs_main_parameters,
    ) -> Result<ServiceBinding, GoalProviderFailure> {
        let audience =
            crate::ServiceAudience::new(&parameters.aud).map_err(GoalProviderFailure::Policy)?;
        let lxm_str = parameters
            .lxm
            .as_deref()
            .ok_or(GoalProviderFailure::Binding(
                GoalBindingFailure::CredentialField("lxm"),
            ))?;
        let lxm = neco_atproto_core::Nsid::new(lxm_str).map_err(|source| {
            GoalProviderFailure::PolicyCause {
                policy: PolicyFailure::MethodBinding,
                source: Box::new(source),
            }
        })?;
        let exp = parameters
            .exp
            .as_ref()
            .ok_or(GoalProviderFailure::Policy(PolicyFailure::Expiry))?;
        let cx = crate::initialize_lexicon().map_err(|cause| {
            GoalProviderFailure::Sdk(SdkFailure::new(
                "com.atproto.server.getServiceAuth",
                ExecutionPhase::Initialization,
                SdkFailureKind::Initialization,
                crate::SdkCause::LexiconInitialization(cause),
            ))
        })?;
        let expires_at =
            crate::execution_policy::service_expiry(cx, exp).map_err(|cause| match cause {
                crate::execution_policy::ExpiryFailure::Policy(policy) => {
                    GoalProviderFailure::Policy(policy)
                }
                crate::execution_policy::ExpiryFailure::Runtime(runtime) => {
                    GoalProviderFailure::Sdk(SdkFailure::new(
                        "com.atproto.server.getServiceAuth",
                        ExecutionPhase::Codec,
                        SdkFailureKind::Runtime,
                        crate::SdkCause::Runtime(runtime),
                    ))
                }
            })?;
        let (purpose, recipient) = match &self.effects.video {
            Some(VideoContract::Lexicon { purpose, recipient }) => (*purpose, recipient.clone()),
            Some(VideoContract::BlueskyVideoUpload { .. }) => self
                .video_binding
                .as_ref()
                .map(|binding| (binding.3, binding.4.clone()))
                .ok_or(GoalProviderFailure::Binding(
                    GoalBindingFailure::MissingVideoContract,
                ))?,
            None => {
                return Err(GoalProviderFailure::Binding(
                    GoalBindingFailure::MissingVideoContract,
                ))
            }
        };
        self.effects
            .session
            .as_ref()
            .ok_or(GoalProviderFailure::Binding(
                GoalBindingFailure::MissingSession,
            ))?;
        Ok(ServiceBinding {
            audience,
            lxm,
            expires_at,
            purpose,
            recipient,
        })
    }
    pub fn acquire_service(
        &mut self,
        site: &'static str,
        binding: ServiceBinding,
        token: &str,
    ) -> Result<(), GoalProviderFailure> {
        let issuer = self
            .effects
            .session
            .as_ref()
            .ok_or(GoalProviderFailure::Binding(
                GoalBindingFailure::MissingSession,
            ))?;
        let credential = ServiceCredential::acquired(
            issuer,
            binding.audience,
            binding.lxm,
            binding.expires_at,
            binding.purpose,
            binding.recipient,
            token.to_owned(),
        )
        .map_err(GoalProviderFailure::Policy)?;
        *self.effects.service = Some(credential);
        self.completed_effects
            .push(GoalEffect::ServiceAcquired { site });
        Ok(())
    }
}
fn caller_port(recipe: RecipeId, port: &str) -> Result<&'static PortRequirement, GoalFailure> {
    recipe
        .ports()
        .iter()
        .find(|required| {
            required.id == port && required.ownership != PortOwnership::SelectedSession
        })
        .ok_or_else(|| {
            selection_failure(
                recipe,
                GoalSelectionFailure::UnknownPort {
                    recipe,
                    port: port.into(),
                },
            )
        })
}
fn type_reference<'g>(
    generation: &'g CheckedSignatureGeneration,
    type_id: &str,
) -> Result<&'g necoherence::semantic_types::TypeRef, rt::RuntimeFailure> {
    generation
        .graph()
        .nodes
        .iter()
        .find(|node| node.reference.definition_name.as_ref() == type_id)
        .map(|node| &node.reference)
        .ok_or_else(|| rt::RuntimeFailure::UnknownTargetType {
            target_id: type_id.to_owned(),
        })
}
fn input_failure(
    recipe: RecipeId,
    port: &str,
    cause: crate::adapter::AdapterRuntimeFailure,
) -> GoalFailure {
    GoalFailure {
        goal: Some(recipe.goal()),
        recipe: Some(recipe),
        cause: GoalFailureCause::Input {
            recipe,
            port: port.into(),
            cause,
        },
        receipts: Vec::new(),
        effects: Vec::new(),
    }
}
fn selection_failure(recipe: RecipeId, cause: GoalSelectionFailure) -> GoalFailure {
    GoalFailure {
        goal: Some(recipe.goal()),
        recipe: Some(recipe),
        cause: GoalFailureCause::Selection(cause),
        receipts: Vec::new(),
        effects: Vec::new(),
    }
}
pub(crate) fn native<T: WireValue>(
    cx: &lexicon::Context<'_>,
    generation: &CheckedSignatureGeneration,
    type_id: &str,
    value: JsonValue,
) -> Result<T, GoalProviderFailure> {
    let _ = type_reference(generation, type_id)
        .map_err(|cause| GoalProviderFailure::Binding(GoalBindingFailure::Native(cause)))?;
    lexicon::decode_value::<T>(cx, value)
        .map_err(|cause| GoalProviderFailure::Binding(GoalBindingFailure::Native(cause)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_with_session_tokens_show_only_did_and_handle() {
        let member = |name: &str, value: &str| (name.to_owned(), JsonValue::Str(value.into()));
        for token in ["accessJwt", "refreshJwt"] {
            let value = JsonValue::Obj(vec![
                member("did", "did:plc:account"),
                member("handle", "account.test"),
                member(token, "secret"),
            ]);
            assert!(
                matches!(json_view(value).unwrap(), GoalValueView::Session { did: Some(did), handle: Some(handle) } if did == "did:plc:account" && handle == "account.test")
            );
        }
        let value = JsonValue::Obj(vec![member("did", "did:plc:account")]);
        assert!(
            matches!(json_view(value).unwrap(), GoalValueView::Json(text) if text == r#"{"did":"did:plc:account"}"#)
        );
    }
}
