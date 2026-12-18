#[cfg(feature = "session-barrier")]
use crate::session_barrier::{self, BarrierPoint};
use crate::{
    command::usage,
    config, environment,
    failure::{CliFailure, SessionFailure},
    identity,
    session_context::{refresh_exchange_at, refresh_outcome, sdk_token_expired},
    session_store::FileSessionStore,
};
use neco_atproto::{
    client::RefreshFailureOutcome,
    credentials::{SessionCredential, StoredSession},
    goals::{
        GoalBindingFailure, GoalEffect, GoalEngine, GoalExecution, GoalFailure, GoalFailureCause,
        GoalId, GoalInput, GoalInputs, GoalOutcome, GoalProviderFailure, GoalRequest, GoalSite,
        GoalValueView, PortOwnership, RecipeId, RecipeSelection, SiteBoundary, SiteOutcome,
    },
    oauth::{
        slot::{
            plan_logout_post, plan_pre_consume, plan_refresh_post, ConsumeOutcome, ConsumePurpose,
            ConsumeRejection, ExchangeDisposition, LogoutConfirmBranch, NoncePutOutcome, Occupant,
            RefreshConsumer, RefreshGrant, RefreshTokenState, RereadOccupant, SessionRevision,
            StoreWriteOutcome, UnknownDisposition, Versioned,
        },
        OAuthExecutionControl, OAuthHttpClient, OAuthNetwork, OAuthSessionStore, OAuthStoreFailure,
    },
    Client, RouteAuthority, RouteRole, RouteSelection, SessionTokenPurpose,
};
use neco_atproto_xrpc::HttpHostAdapter;
use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Debug, PartialEq, Eq)]
pub enum GoalInvocation {
    List,
    Run {
        goal: GoalId,
        recipe: Option<RecipeId>,
        inputs: Vec<(String, GoalInputSource)>,
        media_types: Vec<(String, String)>,
        output: Option<PathBuf>,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum GoalInputSource {
    Json(String),
    File(PathBuf),
}

pub fn execute(invocation: GoalInvocation) -> Result<String, CliFailure> {
    match invocation {
        GoalInvocation::List => Ok(list()),
        GoalInvocation::Run {
            goal,
            recipe,
            inputs,
            media_types,
            output,
        } => run(goal, recipe, &inputs, &media_types, output.as_deref()),
    }
}

pub fn list() -> String {
    let mut text = String::new();
    for goal in GoalId::ALL {
        let _ = writeln!(text, "goal {}", goal.as_str());
        for recipe in goal.recipes() {
            let _ = writeln!(text, "  recipe {}", recipe.as_str());
            for port in caller_ports(*recipe) {
                let _ = writeln!(text, "    input {} {}", port.id, port.type_id);
            }
            for site in recipe.sites() {
                let _ = writeln!(text, "    site {} {}", site.id, site.operation);
            }
        }
    }
    text
}

fn caller_ports(
    recipe: RecipeId,
) -> impl Iterator<Item = &'static neco_atproto::goals::PortRequirement> {
    recipe
        .ports()
        .iter()
        .filter(|port| port.ownership != PortOwnership::SelectedSession)
}

fn candidates(goal: GoalId, recipe: Option<RecipeId>) -> Vec<RecipeId> {
    recipe.map_or_else(|| goal.recipes().to_vec(), |recipe| vec![recipe])
}

fn is_refresh_goal(goal: GoalId) -> bool {
    matches!(
        goal,
        GoalId::ComAtprotoServerRefreshSession | GoalId::SessionCurrent
    )
}

fn run(
    goal: GoalId,
    recipe: Option<RecipeId>,
    inputs: &[(String, GoalInputSource)],
    media_types: &[(String, String)],
    output: Option<&Path>,
) -> Result<String, CliFailure> {
    let mut store = FileSessionStore::from_environment()?;
    let network = environment::configured()?.1;
    let client = Client::new().map_err(CliFailure::Sdk)?;
    let engine = GoalEngine::new(&client).map_err(CliFailure::Goal)?;
    let recipes = candidates(goal, recipe);
    let goal_inputs = goal_inputs(&engine, &recipes, inputs)?;
    for (site, _) in media_types {
        if !recipes
            .iter()
            .any(|recipe| recipe.sites().iter().any(|known| known.id == site))
        {
            return Err(CliFailure::Usage(usage(
                "goal",
                &format!("unknown site {site}; use goal to list each recipe's sites"),
            )));
        }
    }
    let mut output = output.map(OutputFile::create).transpose()?;
    let selection = recipe.map_or(RecipeSelection::RequireUnique, RecipeSelection::Explicit);
    let endpoints = Endpoints {
        pds: config::get("pds-endpoint")?,
        appview: config::get("appview-endpoint")?,
    };
    let mut refreshed = false;
    loop {
        let record = store
            .read_active_record(Some(network))
            .map_err(CliFailure::Session)?;
        let initial_revision = record.revision;
        let session = match record.value {
            Occupant::Session(session) => Some(session),
            Occupant::Vacant => None,
        };
        let plans = plan_sites(&client, &recipes, session.as_ref(), &endpoints)?;
        match execute_once(
            &mut store,
            &engine,
            network,
            goal,
            selection,
            goal_inputs.clone(),
            initial_revision,
            session,
            &plans,
            media_types,
        )? {
            ExecuteResult::AlreadyRefreshed(reread) => {
                if is_refresh_goal(goal) {
                    let text = format!(
                        "did={} handle=none\n",
                        reread.value.binding().did().as_str()
                    );
                    return match output.as_mut() {
                        Some(file) => Ok(file.write(text.as_bytes())? + "\n"),
                        None => Ok(text),
                    };
                }
            }
            ExecuteResult::Outcome(outcome) => match outcome {
                GoalOutcome::Failed(failure) if !refreshed && expired(&failure) => {
                    let report =
                        refresh_exchange_at(&mut store, "goal", network, Some(initial_revision))
                            .map_err(CliFailure::Session)?;
                    refresh_outcome(report).map_err(CliFailure::Session)?;
                    refreshed = true;
                }
                outcome => return display(&engine, outcome, output.as_mut()),
            },
        }
    }
}

fn goal_inputs(
    engine: &GoalEngine<'_>,
    recipes: &[RecipeId],
    inputs: &[(String, GoalInputSource)],
) -> Result<GoalInputs, CliFailure> {
    let mut goal_inputs = GoalInputs::new();
    for (port, source) in inputs {
        let mut supplied = false;
        for recipe in recipes {
            if !caller_ports(*recipe).any(|known| known.id == port) {
                continue;
            }
            let input = match source {
                GoalInputSource::Json(text) => engine
                    .input_json(*recipe, port, text)
                    .map_err(CliFailure::Goal)?,
                GoalInputSource::File(path) => file_input(engine, *recipe, port, path)?,
            };
            goal_inputs.insert(*recipe, port.clone(), input);
            supplied = true;
        }
        if !supplied {
            return Err(CliFailure::Usage(usage(
                "goal",
                &format!("unknown input port {port}; use goal to list each recipe's input ports"),
            )));
        }
    }
    Ok(goal_inputs)
}

fn file_input(
    engine: &GoalEngine<'_>,
    recipe: RecipeId,
    port: &str,
    path: &Path,
) -> Result<GoalInput, CliFailure> {
    let bytes = read(path)?;
    match engine.input_bytes(recipe, port, bytes.clone()) {
        Err(failure) if matches!(failure.cause(), GoalFailureCause::Selection(_)) => {
            engine.input_json(recipe, port, &String::from_utf8_lossy(&bytes))
        }
        result => result,
    }
    .map_err(CliFailure::Goal)
}

fn read(path: &Path) -> Result<Vec<u8>, CliFailure> {
    std::fs::read(path).map_err(|failure| CliFailure::Io {
        operation: "read input file",
        target: path.to_owned(),
        kind: failure.kind(),
    })
}

struct Endpoints {
    pds: String,
    appview: String,
}

#[derive(Clone, Copy)]
enum SiteKind {
    Anonymous,
    Bearer(SessionTokenPurpose),
    OAuth,
}

struct SitePlan {
    recipe: RecipeId,
    site: &'static str,
    endpoint: String,
    role: RouteRole,
    kind: SiteKind,
}

fn plan_sites(
    client: &Client,
    recipes: &[RecipeId],
    session: Option<&StoredSession>,
    endpoints: &Endpoints,
) -> Result<Vec<SitePlan>, CliFailure> {
    let policy = client.policy();
    let session_endpoint = session.map_or_else(
        || endpoints.pds.clone(),
        |session| session.binding().resource().as_str().to_owned(),
    );
    let oauth = session
        .is_some_and(|session| matches!(session.credential(), SessionCredential::OAuthDpop(_)));
    let mut plans = Vec::new();
    for recipe in recipes {
        for site in recipe.sites() {
            let roles = |authority| policy.route_roles(site.operation, authority);
            let (access, refresh, anonymous) = (
                roles(RouteAuthority::Access),
                roles(RouteAuthority::Refresh),
                roles(RouteAuthority::Anonymous),
            );
            let plan = |endpoint: &str, role: RouteRole, kind| SitePlan {
                recipe: *recipe,
                site: site.id,
                endpoint: endpoint.to_owned(),
                role,
                kind,
            };
            let anonymous_plan = || {
                anonymous.iter().find_map(|role| match role {
                    RouteRole::PublicAppView => {
                        Some(plan(&endpoints.appview, *role, SiteKind::Anonymous))
                    }
                    RouteRole::Video => None,
                    _ => Some(plan(&endpoints.pds, *role, SiteKind::Anonymous)),
                })
            };
            let selected =
                if session.is_none() && !recipe.installs_session() && !anonymous.is_empty() {
                    anonymous_plan()
                } else if let (Some(role), true) = (access.first(), oauth) {
                    Some(plan(&session_endpoint, *role, SiteKind::OAuth))
                } else if let Some(role) = access.first() {
                    Some(plan(
                        &session_endpoint,
                        *role,
                        SiteKind::Bearer(SessionTokenPurpose::Access),
                    ))
                } else if let (Some(role), false) = (refresh.first(), oauth) {
                    Some(plan(
                        &session_endpoint,
                        *role,
                        SiteKind::Bearer(SessionTokenPurpose::Refresh),
                    ))
                } else {
                    anonymous_plan()
                };
            plans.extend(selected);
        }
    }
    Ok(plans)
}

enum PlannedSite<'a> {
    Anonymous {
        plan: &'a SitePlan,
        executor: HttpHostAdapter,
    },
    Bearer {
        plan: &'a SitePlan,
        purpose: SessionTokenPurpose,
        executor: HttpHostAdapter,
    },
    OAuth {
        plan: &'a SitePlan,
        http: OAuthHttpClient,
    },
}

impl<'a> PlannedSite<'a> {
    fn build(plan: &'a SitePlan, network: OAuthNetwork) -> Result<Self, CliFailure> {
        match plan.kind {
            SiteKind::Anonymous => Ok(Self::Anonymous {
                plan,
                executor: identity::xrpc_executor(&plan.endpoint),
            }),
            SiteKind::Bearer(purpose) => Ok(Self::Bearer {
                plan,
                purpose,
                executor: identity::xrpc_executor(&plan.endpoint),
            }),
            SiteKind::OAuth => Ok(Self::OAuth {
                plan,
                http: OAuthHttpClient::new(
                    network,
                    neco_atproto::xrpc_http_configuration(),
                    Duration::from_secs(30),
                )
                .map_err(|failure| CliFailure::Session(SessionFailure::Credential(failure)))?,
            }),
        }
    }

    fn plan(&self) -> &'a SitePlan {
        match self {
            Self::Anonymous { plan, .. } | Self::Bearer { plan, .. } | Self::OAuth { plan, .. } => {
                plan
            }
        }
    }
}

struct CliSiteBoundary<'s> {
    store: &'s mut FileSessionStore,
    working_revision: SessionRevision,
    active_grant: Option<RefreshGrant>,
    last_available: Option<StoredSession>,
    already_refreshed: Option<Versioned<StoredSession>>,
}

impl<'s> CliSiteBoundary<'s> {
    fn new(store: &'s mut FileSessionStore, initial_revision: SessionRevision) -> Self {
        Self {
            store,
            working_revision: initial_revision,
            active_grant: None,
            last_available: None,
            already_refreshed: None,
        }
    }
}

fn site_operation_for(recipe: RecipeId, site_id: &str) -> &'static str {
    recipe
        .sites()
        .iter()
        .find(|site| site.id == site_id)
        .map_or("", |site| site.operation)
}

fn site_is_clear_session(recipe: RecipeId, site_id: &str) -> bool {
    site_operation_for(recipe, site_id) == "com.atproto.server.deleteSession"
}

fn site_is_refresh_session(recipe: RecipeId, site_id: &str) -> bool {
    site_operation_for(recipe, site_id) == "com.atproto.server.refreshSession"
}

fn disposition_from_refresh_outcome(outcome: &RefreshFailureOutcome) -> ExchangeDisposition {
    match outcome {
        RefreshFailureOutcome::NotSent(_) => ExchangeDisposition::NotSent,
        RefreshFailureOutcome::Rejected(_) => ExchangeDisposition::Rejected,
        RefreshFailureOutcome::Unknown(unknown) => {
            ExchangeDisposition::Unknown(UnknownDisposition::from_cause(unknown.cause))
        }
    }
}

impl SiteBoundary for CliSiteBoundary<'_> {
    fn before_refresh_site(
        &mut self,
        recipe: RecipeId,
        site: &'static str,
        session: &mut Option<StoredSession>,
    ) -> Result<&RefreshGrant, GoalProviderFailure> {
        if session.is_none() {
            return Err(GoalProviderFailure::Binding(
                GoalBindingFailure::MissingSession,
            ));
        }
        let purpose = if site_is_clear_session(recipe, site) {
            ConsumePurpose::Logout { force: false }
        } else {
            ConsumePurpose::Refresh
        };
        let wait = self.store.lock_wait();
        let outcome = match self.store.consume(self.working_revision, purpose, wait) {
            Ok(outcome) => outcome,
            Err(store_err) => {
                let _decision = plan_pre_consume(
                    purpose,
                    RereadOccupant::Session {
                        same_revision: true,
                        refresh: RefreshTokenState::Available,
                    },
                    StoreWriteOutcome::from_result(&Err::<(), _>(store_err.clone())),
                );
                return Err(GoalProviderFailure::Store(store_err));
            }
        };
        match outcome {
            ConsumeOutcome::Grant(grant) => {
                let _decision = plan_pre_consume(
                    purpose,
                    RereadOccupant::Session {
                        same_revision: true,
                        refresh: RefreshTokenState::Available,
                    },
                    StoreWriteOutcome::Succeeded,
                );
                self.working_revision = grant.consumed_revision();
                self.last_available = session.clone();
                if let Some(current) = session.as_ref() {
                    *session = current.with_consumed_refresh();
                }
                self.active_grant = Some(grant);
                self.active_grant
                    .as_ref()
                    .ok_or(GoalProviderFailure::Binding(
                        GoalBindingFailure::MissingSite(site),
                    ))
            }
            ConsumeOutcome::AlreadyRefreshed(reread) => {
                let _decision = plan_pre_consume(
                    purpose,
                    RereadOccupant::Session {
                        same_revision: false,
                        refresh: RefreshTokenState::Available,
                    },
                    StoreWriteOutcome::NotNeeded,
                );
                let expected = self.working_revision;
                let found = reread.revision;
                self.working_revision = found;
                *session = Some(reread.value.clone());
                self.already_refreshed = Some(reread);
                Err(GoalProviderFailure::Store(OAuthStoreFailure::superseded(
                    expected, found,
                )))
            }
            ConsumeOutcome::Rejected(ConsumeRejection::MissingSession) => {
                let _decision = plan_pre_consume(
                    purpose,
                    RereadOccupant::Vacant,
                    StoreWriteOutcome::NotNeeded,
                );
                Err(GoalProviderFailure::Binding(
                    GoalBindingFailure::MissingSession,
                ))
            }
            ConsumeOutcome::Rejected(ConsumeRejection::MissingRefreshToken) => {
                let _decision = plan_pre_consume(
                    purpose,
                    RereadOccupant::Session {
                        same_revision: true,
                        refresh: RefreshTokenState::Unavailable,
                    },
                    StoreWriteOutcome::NotNeeded,
                );
                Err(GoalProviderFailure::Binding(
                    GoalBindingFailure::MissingRefreshToken(site),
                ))
            }
            ConsumeOutcome::Rejected(ConsumeRejection::RefreshConsumed) => {
                let _decision = plan_pre_consume(
                    purpose,
                    RereadOccupant::Session {
                        same_revision: true,
                        refresh: RefreshTokenState::Consumed,
                    },
                    StoreWriteOutcome::NotNeeded,
                );
                Err(GoalProviderFailure::Binding(
                    GoalBindingFailure::RefreshConsumed(site),
                ))
            }
            ConsumeOutcome::Rejected(ConsumeRejection::Superseded { expected, found }) => Err(
                GoalProviderFailure::Store(OAuthStoreFailure::superseded(expected, found)),
            ),
            ConsumeOutcome::Cleared(rev) => Err(GoalProviderFailure::Store(
                OAuthStoreFailure::superseded(self.working_revision, rev),
            )),
        }
    }

    fn finish_site(
        &mut self,
        recipe: RecipeId,
        site: &'static str,
        outcome: SiteOutcome<'_>,
        session: &mut Option<StoredSession>,
    ) -> Result<(), GoalProviderFailure> {
        let is_refresh_effect = site_is_refresh_session(recipe, site);
        let is_clear_effect = site_is_clear_session(recipe, site);
        match outcome {
            SiteOutcome::Installed(next) => {
                if is_refresh_effect && session.is_none() {
                    return Err(GoalProviderFailure::Binding(
                        GoalBindingFailure::EffectWithoutSession(site),
                    ));
                }
                if let Some(grant) = self.active_grant.take() {
                    let write_res = grant.complete(self.store, Occupant::Session(next.clone()));
                    let _decision = plan_refresh_post(
                        ExchangeDisposition::Accepted,
                        StoreWriteOutcome::from_result(&write_res),
                        NoncePutOutcome::NoneOrOk,
                    );
                    self.working_revision = write_res.map_err(GoalProviderFailure::Store)?;
                } else {
                    self.working_revision = self
                        .store
                        .replace_active(self.working_revision, Occupant::Session(next.clone()))
                        .map_err(GoalProviderFailure::Store)?;
                }
                self.last_available = None;
                *session = Some(next);
                #[cfg(feature = "session-barrier")]
                session_barrier::hit(BarrierPoint::GoalSiteAfterResponse);
            }
            SiteOutcome::Cleared => {
                if let Some(grant) = self.active_grant.take() {
                    let write_res = grant.complete_clear(self.store);
                    let _decision = plan_logout_post(
                        ExchangeDisposition::Accepted,
                        LogoutConfirmBranch::NonInteractive,
                        StoreWriteOutcome::NotNeeded,
                        StoreWriteOutcome::from_result(&write_res),
                    );
                    self.working_revision = write_res.map_err(GoalProviderFailure::Store)?;
                } else {
                    self.working_revision = self
                        .store
                        .clear_active(self.working_revision)
                        .map_err(GoalProviderFailure::Store)?;
                }
                self.last_available = None;
                *session = None;
                #[cfg(feature = "session-barrier")]
                session_barrier::hit(BarrierPoint::GoalSiteAfterResponse);
            }
            SiteOutcome::Failed(Some(refresh_outcome)) => {
                let disposition = disposition_from_refresh_outcome(refresh_outcome);
                match disposition {
                    ExchangeDisposition::NotSent => {
                        if let Some(grant) = self.active_grant.take() {
                            let write_res = grant.restore(self.store);
                            if is_clear_effect {
                                let _decision = plan_logout_post(
                                    disposition,
                                    LogoutConfirmBranch::NonInteractive,
                                    StoreWriteOutcome::from_result(&write_res),
                                    StoreWriteOutcome::NotNeeded,
                                );
                            } else {
                                let _decision = plan_refresh_post(
                                    disposition,
                                    StoreWriteOutcome::from_result(&write_res),
                                    NoncePutOutcome::NoneOrOk,
                                );
                            }
                            self.working_revision =
                                write_res.map_err(GoalProviderFailure::Store)?;
                            if let Some(restored) = self.last_available.take() {
                                *session = Some(restored);
                            }
                        }
                    }
                    ExchangeDisposition::Rejected
                    | ExchangeDisposition::Unknown(_)
                    | ExchangeDisposition::Accepted => {
                        drop(self.active_grant.take());
                        self.last_available = None;
                        if is_clear_effect {
                            let _decision = plan_logout_post(
                                disposition,
                                LogoutConfirmBranch::NonInteractive,
                                StoreWriteOutcome::NotNeeded,
                                StoreWriteOutcome::NotNeeded,
                            );
                        } else {
                            let _decision = plan_refresh_post(
                                disposition,
                                StoreWriteOutcome::NotNeeded,
                                NoncePutOutcome::NoneOrOk,
                            );
                        }
                    }
                }
            }
            SiteOutcome::Failed(None) => {
                drop(self.active_grant.take());
                self.last_available = None;
            }
        }
        Ok(())
    }

    fn oauth_store(&mut self) -> Option<&mut dyn OAuthSessionStore> {
        Some(self.store)
    }
}

fn validate_effect_sequence(
    effects: &[GoalEffect],
    initial_has_session: bool,
) -> Result<bool, SessionFailure> {
    let mut has_session = initial_has_session;
    for effect in effects {
        has_session = match effect {
            GoalEffect::SessionInstalled { .. } => true,
            GoalEffect::SessionRefreshed { site } => {
                if has_session {
                    true
                } else {
                    return Err(SessionFailure::EffectWithoutSession { site });
                }
            }
            GoalEffect::SessionCleared { site } => {
                if has_session {
                    false
                } else {
                    return Err(SessionFailure::EffectWithoutSession { site });
                }
            }
            GoalEffect::ServiceAcquired { site } => {
                if has_session {
                    true
                } else {
                    return Err(SessionFailure::EffectWithoutSession { site });
                }
            }
        };
    }
    Ok(has_session)
}

enum ExecuteResult {
    AlreadyRefreshed(Versioned<StoredSession>),
    Outcome(GoalOutcome),
}

#[allow(clippy::too_many_arguments)]
fn execute_once(
    store: &mut FileSessionStore,
    engine: &GoalEngine<'_>,
    network: OAuthNetwork,
    goal: GoalId,
    recipe: RecipeSelection,
    inputs: GoalInputs,
    initial_revision: SessionRevision,
    session: Option<StoredSession>,
    plans: &[SitePlan],
    media_types: &[(String, String)],
) -> Result<ExecuteResult, CliFailure> {
    execute_once_at(
        store,
        engine,
        network,
        goal,
        recipe,
        inputs,
        initial_revision,
        session,
        plans,
        media_types,
        SystemTime::now(),
    )
}

#[allow(clippy::too_many_arguments)]
fn execute_once_at(
    store: &mut FileSessionStore,
    engine: &GoalEngine<'_>,
    network: OAuthNetwork,
    goal: GoalId,
    recipe: RecipeSelection,
    inputs: GoalInputs,
    initial_revision: SessionRevision,
    mut session: Option<StoredSession>,
    plans: &[SitePlan],
    media_types: &[(String, String)],
    now: SystemTime,
) -> Result<ExecuteResult, CliFailure> {
    let initial_has_session = session.is_some();
    let mut planned = plans
        .iter()
        .map(|plan| PlannedSite::build(plan, network))
        .collect::<Result<Vec<_>, CliFailure>>()?;
    let mut service = None;
    let now = now
        .duration_since(UNIX_EPOCH)
        .map_err(CliFailure::Clock)?
        .as_secs();
    let (outcome, already_refreshed) = {
        let mut boundary = CliSiteBoundary::new(store, initial_revision);
        let outcome = {
            let mut execution = GoalExecution::new(&mut session, &mut service, &mut boundary, now);
            for planned_site in &mut planned {
                let plan = planned_site.plan();
                let route =
                    RouteSelection::for_operation(site_operation(plan), &plan.endpoint, plan.role)
                        .map_err(|failure| CliFailure::Session(SessionFailure::Route(failure)))?;
                let site = match planned_site {
                    PlannedSite::Anonymous { executor, .. } => GoalSite::anonymous(route, executor),
                    PlannedSite::Bearer {
                        purpose, executor, ..
                    } => GoalSite::bearer(route, executor, *purpose),
                    PlannedSite::OAuth { http, .. } => {
                        GoalSite::oauth(route, http, OAuthExecutionControl::default())
                    }
                }
                .map_err(CliFailure::Sdk)?;
                let site = match media_types.iter().rev().find(|(site, _)| site == plan.site) {
                    Some((_, media_type)) => site.with_media_type(media_type),
                    None => site,
                };
                execution.bind(plan.recipe, plan.site, site);
            }
            engine.execute(
                GoalRequest {
                    goal,
                    recipe,
                    inputs,
                },
                &mut execution,
            )
        };
        (outcome, boundary.already_refreshed)
    };
    if let Some(reread) = already_refreshed {
        return Ok(ExecuteResult::AlreadyRefreshed(reread));
    }
    let effects = match &outcome {
        GoalOutcome::Completed(response) => response.effects.as_slice(),
        GoalOutcome::Failed(failure) => failure.effects(),
        GoalOutcome::NeedsInput(_) => &[],
    };
    validate_effect_sequence(effects, initial_has_session).map_err(CliFailure::Session)?;
    Ok(ExecuteResult::Outcome(outcome))
}

fn site_operation(plan: &SitePlan) -> &'static str {
    plan.recipe
        .sites()
        .iter()
        .find(|site| site.id == plan.site)
        .map_or("", |site| site.operation)
}

fn expired(failure: &GoalFailure) -> bool {
    let provider = match failure.cause() {
        GoalFailureCause::Provider(cause) => Some(cause),
        GoalFailureCause::Execution(cause) => cause.provider(),
        _ => None,
    };
    failure.receipts().is_empty()
        && matches!(provider, Some(GoalProviderFailure::Sdk(cause)) if sdk_token_expired(cause))
}

struct OutputFile<'p> {
    path: &'p Path,
    file: std::fs::File,
}

impl<'p> OutputFile<'p> {
    fn create(path: &'p Path) -> Result<Self, CliFailure> {
        let file = std::fs::File::create(path).map_err(|failure| CliFailure::Io {
            operation: "create output file",
            target: path.to_owned(),
            kind: failure.kind(),
        })?;
        Ok(Self { path, file })
    }

    fn write(&mut self, bytes: &[u8]) -> Result<String, CliFailure> {
        use std::io::Write;
        self.file
            .write_all(bytes)
            .map_err(|failure| CliFailure::Io {
                operation: "write output file",
                target: self.path.to_owned(),
                kind: failure.kind(),
            })?;
        Ok(format!(
            "wrote {} bytes={}",
            self.path.display(),
            bytes.len()
        ))
    }
}

fn display(
    engine: &GoalEngine<'_>,
    outcome: GoalOutcome,
    output: Option<&mut OutputFile<'_>>,
) -> Result<String, CliFailure> {
    let text = match outcome {
        GoalOutcome::Completed(response) => match engine
            .value_json(&response.value)
            .map_err(CliFailure::Goal)?
        {
            GoalValueView::Session { did, handle } => (
                format!(
                    "did={} handle={}\n",
                    did.as_deref().unwrap_or("none"),
                    handle.as_deref().unwrap_or("none")
                ),
                None,
            ),
            GoalValueView::Json(text) => (text + "\n", None),
            GoalValueView::Binary(value) => (
                format!(
                    "binary media_type={} bytes={}\n",
                    value.media_type,
                    value.bytes.len()
                ),
                Some((value.media_type.clone(), value.bytes.clone())),
            ),
        },
        GoalOutcome::NeedsInput(needs) => {
            return Err(discard(output, CliFailure::GoalNeedsInput(needs)))
        }
        GoalOutcome::Failed(failure) => return Err(discard(output, CliFailure::Goal(failure))),
    };
    match (text, output) {
        ((text, _), None) => Ok(text),
        ((_, Some((media_type, bytes))), Some(file)) => {
            Ok(format!("{} media_type={media_type}\n", file.write(&bytes)?))
        }
        ((text, None), Some(file)) => Ok(file.write(text.as_bytes())? + "\n"),
    }
}

fn discard(output: Option<&mut OutputFile<'_>>, failure: CliFailure) -> CliFailure {
    if let Some(file) = output {
        let _ = std::fs::remove_file(file.path);
    }
    failure
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::failure::CliSessionFailureKind;
    use neco_atproto::credentials::RefreshState;
    use neco_atproto_core::Did;

    #[test]
    fn list_names_every_catalog_goal_once() {
        let text = list();
        let goals: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("goal "))
            .collect();
        assert_eq!(goals.len(), GoalId::ALL.len());
        assert_eq!(goals.len(), 64);
        for goal in GoalId::ALL {
            assert!(goals.contains(&goal.as_str()), "{}", goal.as_str());
        }
        assert!(text.contains("  recipe session.current.refresh\n"));
        assert!(text
            .contains("    input operation.input com.atproto.repo.uploadBlob@/defs/main/input\n"));
    }

    fn engine_run(
        endpoint: &str,
        inputs: &[(String, GoalInputSource)],
    ) -> Result<String, CliFailure> {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(dir.path().to_owned());
        let client = Client::new().map_err(CliFailure::Sdk)?;
        let engine = GoalEngine::new(&client).map_err(CliFailure::Goal)?;
        let goal = GoalId::parse("com.atproto.identity.resolveHandle").unwrap();
        let recipes = candidates(goal, None);
        let goal_inputs = goal_inputs(&engine, &recipes, inputs)?;
        let endpoints = Endpoints {
            pds: endpoint.into(),
            appview: endpoint.into(),
        };
        let plans = plan_sites(&client, &recipes, None, &endpoints)?;
        let ExecuteResult::Outcome(outcome) = execute_once(
            &mut store,
            &engine,
            OAuthNetwork::Development,
            goal,
            RecipeSelection::RequireUnique,
            goal_inputs,
            SessionRevision::ABSENT,
            None,
            &plans,
            &[],
        )?
        else {
            panic!("unexpected AlreadyRefreshed");
        };
        display(&engine, outcome, None)
    }

    #[test]
    fn json_input_and_value_round_trip_through_one_request() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let body = r#"{"did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}"#;
        let server = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            String::from_utf8(request).unwrap()
        });
        let output = engine_run(
            &endpoint,
            &[(
                "operation.params".into(),
                GoalInputSource::Json(r#"{"handle":"account.test"}"#.into()),
            )],
        )
        .unwrap();
        assert_eq!(output, format!("{body}\n"));
        let request = server.join().unwrap();
        assert!(
            request
                .starts_with("GET /xrpc/com.atproto.identity.resolveHandle?handle=account.test "),
            "{request}"
        );
    }

    #[test]
    fn invalid_or_missing_input_fails_before_any_request() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let invalid = engine_run(
            &endpoint,
            &[(
                "operation.params".into(),
                GoalInputSource::Json(r#"{"handle":7}"#.into()),
            )],
        );
        assert!(
            matches!(invalid, Err(CliFailure::Goal(ref failure)) if matches!(failure.cause(), GoalFailureCause::Input { .. })),
            "{invalid:?}"
        );
        let missing = engine_run(&endpoint, &[]).unwrap_err();
        assert!(matches!(missing, CliFailure::GoalNeedsInput(_)));
        assert!(
            missing.to_string().contains(
                "recipe com.atproto.identity.resolveHandle.default: input operation.params"
            ),
            "{missing}"
        );
        let unknown = engine_run(
            &endpoint,
            &[("other".into(), GoalInputSource::Json("{}".into()))],
        );
        assert!(matches!(unknown, Err(CliFailure::Usage(_))));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn raw_body_ports_accept_bytes_and_json_ports_accept_json() {
        let client = Client::new().unwrap();
        let engine = GoalEngine::new(&client).unwrap();
        let timeline = RecipeId::parse("app.bsky.feed.getTimeline.default").unwrap();
        assert!(engine
            .input_json(timeline, "operation.params", r#"{"limit":5}"#)
            .is_ok());
        assert!(matches!(
            engine
                .input_bytes(timeline, "operation.params", b"{}".to_vec())
                .err()
                .unwrap()
                .cause(),
            GoalFailureCause::Selection(_)
        ));
        let blob = RecipeId::parse("com.atproto.repo.uploadBlob.default").unwrap();
        assert!(engine
            .input_bytes(blob, "operation.input", vec![1, 2, 3])
            .is_ok());
        assert!(matches!(
            engine
                .input_json(blob, "operation.input", "{}")
                .err()
                .unwrap()
                .cause(),
            GoalFailureCause::Selection(_)
        ));
    }

    #[test]
    fn session_sites_follow_the_policy_route_choices() {
        let client = Client::new().unwrap();
        let endpoints = Endpoints {
            pds: "http://pds.test".into(),
            appview: "http://appview.test".into(),
        };
        let site = |goal: &str| {
            let recipes = candidates(GoalId::parse(goal).unwrap(), None);
            plan_sites(&client, &recipes, None, &endpoints)
                .unwrap()
                .into_iter()
                .map(|plan| (plan.endpoint, plan.role))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            site("app.bsky.feed.getTimeline"),
            [("http://pds.test".to_owned(), RouteRole::PdsAccountGateway)]
        );
        assert_eq!(
            site("com.atproto.repo.createRecord"),
            [("http://pds.test".to_owned(), RouteRole::PdsRepository)]
        );
        assert_eq!(
            site("app.bsky.feed.getPostThread"),
            [("http://appview.test".to_owned(), RouteRole::PublicAppView)]
        );
        assert_eq!(
            site("com.atproto.identity.resolveHandle"),
            [("http://pds.test".to_owned(), RouteRole::PdsPublic)]
        );
    }

    #[test]
    fn goal_clock_failure_keeps_system_time_source() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(dir.path().to_owned());
        let client = Client::new().unwrap();
        let engine = GoalEngine::new(&client).unwrap();
        let goal = GoalId::parse("com.atproto.identity.resolveHandle").unwrap();
        let Err(failure) = execute_once_at(
            &mut store,
            &engine,
            OAuthNetwork::Development,
            goal,
            RecipeSelection::RequireUnique,
            GoalInputs::new(),
            SessionRevision::ABSENT,
            None,
            &[],
            &[],
            UNIX_EPOCH - Duration::from_secs(1),
        ) else {
            panic!("expected CliFailure::Clock");
        };
        assert!(matches!(failure, CliFailure::Clock(_)));
        let source = std::error::Error::source(&failure)
            .and_then(|err| err.downcast_ref::<std::time::SystemTimeError>());
        assert!(source.is_some());
    }

    #[test]
    fn goal_failure_keeps_session_source() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(dir.path().to_owned());
        let client = Client::new().unwrap();
        let engine = GoalEngine::new(&client).unwrap();
        let goal = GoalId::parse("com.atproto.identity.resolveHandle").unwrap();
        let recipe = candidates(goal, None)[0];
        let site = recipe.sites()[0];
        let plan = SitePlan {
            recipe,
            site: site.id,
            endpoint: "not a url".into(),
            role: RouteRole::PdsPublic,
            kind: SiteKind::Anonymous,
        };
        let Err(failure) = execute_once_at(
            &mut store,
            &engine,
            OAuthNetwork::Development,
            goal,
            RecipeSelection::RequireUnique,
            GoalInputs::new(),
            SessionRevision::ABSENT,
            None,
            &[plan],
            &[],
            UNIX_EPOCH + Duration::from_secs(1),
        ) else {
            panic!("expected CliFailure::Session");
        };
        let CliFailure::Session(ref session_failure) = failure else {
            panic!("expected CliFailure::Session, got {failure:?}");
        };
        let SessionFailure::Route(ref xrpc_failure) = session_failure else {
            panic!("expected SessionFailure::Route, got {session_failure:?}");
        };
        assert_eq!(xrpc_failure.operation(), site.operation);
        let parse_error = std::error::Error::source(session_failure)
            .and_then(|err| err.source())
            .and_then(|err| err.downcast_ref::<url::ParseError>());
        assert!(parse_error.is_some());
    }

    #[test]
    fn planned_site_follows_each_site_kind() {
        let goal = GoalId::parse("com.atproto.identity.resolveHandle").unwrap();
        let recipe = candidates(goal, None)[0];
        let site = recipe.sites()[0].id;
        let anonymous = SitePlan {
            recipe,
            site,
            endpoint: "http://127.0.0.1:2583".into(),
            role: RouteRole::PdsPublic,
            kind: SiteKind::Anonymous,
        };
        let bearer_access = SitePlan {
            recipe,
            site,
            endpoint: "http://127.0.0.1:2583".into(),
            role: RouteRole::PdsAccountGateway,
            kind: SiteKind::Bearer(SessionTokenPurpose::Access),
        };
        let bearer_refresh = SitePlan {
            recipe,
            site,
            endpoint: "http://127.0.0.1:2583".into(),
            role: RouteRole::PdsAccountGateway,
            kind: SiteKind::Bearer(SessionTokenPurpose::Refresh),
        };
        let oauth = SitePlan {
            recipe,
            site,
            endpoint: "http://127.0.0.1:2583".into(),
            role: RouteRole::PdsAccountGateway,
            kind: SiteKind::OAuth,
        };
        assert!(matches!(
            PlannedSite::build(&anonymous, OAuthNetwork::Development),
            Ok(PlannedSite::Anonymous { .. })
        ));
        assert!(matches!(
            PlannedSite::build(&bearer_access, OAuthNetwork::Development),
            Ok(PlannedSite::Bearer {
                purpose: SessionTokenPurpose::Access,
                ..
            })
        ));
        assert!(matches!(
            PlannedSite::build(&bearer_refresh, OAuthNetwork::Development),
            Ok(PlannedSite::Bearer {
                purpose: SessionTokenPurpose::Refresh,
                ..
            })
        ));
        assert!(matches!(
            PlannedSite::build(&oauth, OAuthNetwork::Development),
            Ok(PlannedSite::OAuth { .. })
        ));
    }

    #[test]
    fn execute_once_resource_matches_plan_kind() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(dir.path().to_owned());
        let client = Client::new().unwrap();
        let engine = GoalEngine::new(&client).unwrap();
        let goal = GoalId::parse("com.atproto.identity.resolveHandle").unwrap();
        let recipe = candidates(goal, None)[0];
        let site = recipe.sites()[0].id;
        for kind in [
            SiteKind::Anonymous,
            SiteKind::Bearer(SessionTokenPurpose::Access),
            SiteKind::Bearer(SessionTokenPurpose::Refresh),
            SiteKind::OAuth,
        ] {
            let plan = SitePlan {
                recipe,
                site,
                endpoint: "http://127.0.0.1:2583".into(),
                role: RouteRole::PdsPublic,
                kind,
            };
            let result = execute_once_at(
                &mut store,
                &engine,
                OAuthNetwork::Development,
                goal,
                RecipeSelection::RequireUnique,
                GoalInputs::new(),
                SessionRevision::ABSENT,
                None,
                &[plan],
                &[],
                UNIX_EPOCH + Duration::from_secs(1),
            );
            if let Err(failure) = result {
                panic!("unexpected failure: {failure:?}");
            }
        }
    }

    fn bearer_session(endpoint: &str, access: &str, refresh: Option<&str>) -> StoredSession {
        StoredSession::bearer(
            Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            neco_atproto::HttpUrl::parse(endpoint).unwrap(),
            access.into(),
            refresh.map(str::to_owned),
        )
        .unwrap()
    }

    #[test]
    fn goal_effect_sequence() {
        let err =
            validate_effect_sequence(&[GoalEffect::SessionRefreshed { site: "refresh" }], false)
                .unwrap_err();
        assert_eq!(
            err.kind(),
            Some(CliSessionFailureKind::EffectWithoutSession)
        );

        let err2 = validate_effect_sequence(
            &[
                GoalEffect::SessionInstalled { site: "login" },
                GoalEffect::SessionCleared { site: "logout" },
                GoalEffect::SessionRefreshed { site: "refresh" },
            ],
            false,
        )
        .unwrap_err();
        assert_eq!(
            err2.kind(),
            Some(CliSessionFailureKind::EffectWithoutSession)
        );

        assert!(validate_effect_sequence(
            &[
                GoalEffect::SessionInstalled { site: "login" },
                GoalEffect::ServiceAcquired { site: "service" },
                GoalEffect::SessionRefreshed { site: "refresh" },
            ],
            false
        )
        .unwrap());

        let dir = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(dir.path().to_owned());
        let initial = bearer_session("http://127.0.0.1:2583", "acc-0", Some("ref-0"));
        let r1 = store
            .replace_active(SessionRevision::ABSENT, Occupant::Session(initial.clone()))
            .unwrap();

        let mut current = Some(initial);
        let mut boundary = CliSiteBoundary::new(&mut store, r1);
        let _grant = boundary
            .before_refresh_site(RecipeId::SessionCurrentRefresh, "refresh", &mut current)
            .unwrap();
        assert_eq!(
            current.as_ref().unwrap().refresh_state(),
            &RefreshState::Consumed
        );
        let refreshed = bearer_session("http://127.0.0.1:2583", "acc-1", Some("ref-1"));
        boundary
            .finish_site(
                RecipeId::SessionCurrentRefresh,
                "refresh",
                SiteOutcome::Installed(refreshed),
                &mut current,
            )
            .unwrap();
        let after = store.read_active().unwrap();
        assert_eq!(after.revision.epoch, r1.epoch);
        assert_eq!(after.revision.revision, 3);
        match after.value {
            Occupant::Session(s) => {
                assert!(matches!(s.refresh_state(), RefreshState::Available(_)))
            }
            Occupant::Vacant => panic!("expected refreshed session"),
        }
    }

    struct NotSentExecutor {
        endpoint: String,
    }

    impl neco_atproto_xrpc::OperationExecutor for NotSentExecutor {
        fn endpoint(&self) -> &str {
            &self.endpoint
        }

        fn execute(
            &mut self,
            operation_id: &str,
            instruction: necoherence::network_effect::HttpWireInstruction,
        ) -> Result<neco_atproto_xrpc::OperationExecution, neco_atproto_xrpc::ExecutionFailure>
        {
            use neco_atproto_xrpc::{
                instruction_digest, CausalIdentity, ExecutionFailure, OperationExecution,
            };
            use necoherence::network_effect::{
                observe_start, prepare, send_command, AttemptIdentity, AttemptInput, CommandStep,
                EffectStatus, HostConfiguration, HostFailure, HostStage, NetworkHostFailure,
                NetworkState, NetworkStep, PrepareStep, StartObservation, UnknownEffectReason,
            };
            use necoherence::request_progression::RequestIdentity;
            use std::sync::Arc;

            let attempt = AttemptIdentity {
                logical: RequestIdentity {
                    kind: operation_id.to_owned(),
                    provenance: "goal-not-sent@1".to_owned(),
                    revision: 0u8.into(),
                },
                ordinal: 0u8.into(),
            };
            let configuration = HostConfiguration {
                request_body_limit: 16_777_216u64.into(),
                response_body_limit: 16_777_216u64.into(),
                cancellation: None,
                monotonic_clock: None,
            };
            let input = AttemptInput {
                attempt: attempt.clone(),
                instruction: instruction.clone(),
                deadline: None,
                configuration: configuration.clone(),
            };
            let (state, prepared) = match prepare(NetworkState::default(), Arc::new(input)) {
                PrepareStep::Prepared(state, prepared) => (state, prepared),
                PrepareStep::Rejected(_, failure) => {
                    return Err(ExecutionFailure::Reducer(failure))
                }
            };
            let (state, _) = match send_command(state, prepared.clone()) {
                CommandStep::CommandReady(state, command) => (state, command),
                CommandStep::Rejected(_, failure) => {
                    return Err(ExecutionFailure::Reducer(failure))
                }
            };
            match observe_start(
                state,
                prepared,
                StartObservation::StartFailed {
                    failure: NetworkHostFailure {
                        attempt: attempt.clone(),
                        stage: HostStage::Start,
                        configuration,
                        cause: HostFailure::ExecutionStartFailed,
                    },
                    effect: EffectStatus::Unknown {
                        reason: UnknownEffectReason::HostFailure,
                    },
                },
            ) {
                NetworkStep::Terminal(state, settled) => Ok(OperationExecution {
                    ledger_record_count: necoherence::network_effect::network_attempts(&state)
                        .len(),
                    issued_command_count: 1,
                    causal_identity: CausalIdentity {
                        attempt,
                        instruction_digest: instruction_digest(&instruction)?,
                        handle: None,
                    },
                    state,
                    terminal: settled.terminal,
                }),
                NetworkStep::Rejected(_, failure) => Err(ExecutionFailure::Reducer(failure)),
                _ => Err(ExecutionFailure::UnexpectedStep),
            }
        }
    }

    #[test]
    fn not_sent_restores_available_all_sites() {
        let unreachable = "http://127.0.0.1:19999".to_owned();

        let dir = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(dir.path().to_owned());
        let r1 = store
            .replace_active(
                SessionRevision::ABSENT,
                Occupant::Session(bearer_session(&unreachable, "acc-1", Some("ref-orig"))),
            )
            .unwrap();
        let report = crate::session_context::refresh_exchange_with_executor(
            &mut store,
            "test",
            OAuthNetwork::Development,
            None,
            |ep| NotSentExecutor {
                endpoint: ep.to_owned(),
            },
        )
        .unwrap();
        let err = crate::session_context::refresh_outcome(report).unwrap_err();
        assert_eq!(err.kind(), Some(CliSessionFailureKind::Transport));
        let after = store.read_active().unwrap();
        assert_eq!(after.revision.epoch, r1.epoch);
        assert_eq!(after.revision.revision, r1.revision + 2);
        match after.value {
            Occupant::Session(s) => {
                assert!(matches!(s.refresh_state(), RefreshState::Available(_)));
            }
            Occupant::Vacant => panic!("expected restored session"),
        }

        let client = Client::new().unwrap();
        let engine = GoalEngine::new(&client).unwrap();
        for (goal, is_clear) in [
            (GoalId::ComAtprotoServerRefreshSession, false),
            (GoalId::ComAtprotoServerDeleteSession, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let mut store = FileSessionStore::new(dir.path().to_owned());
            let mut session = Some(bearer_session(&unreachable, "acc-g", Some("ref-g")));
            let r1 = store
                .replace_active(
                    SessionRevision::ABSENT,
                    Occupant::Session(session.clone().unwrap()),
                )
                .unwrap();
            let recipe = candidates(goal, None)[0];
            let site_id = recipe.sites()[0].id;
            let op = recipe.sites()[0].operation;
            let role = client.policy().route_roles(op, RouteAuthority::Refresh)[0];
            let route = RouteSelection::for_operation(op, &unreachable, role).unwrap();
            let mut executor = NotSentExecutor {
                endpoint: unreachable.clone(),
            };
            let mut service = None;
            let mut boundary = CliSiteBoundary::new(&mut store, r1);
            let mut execution = GoalExecution::new(&mut session, &mut service, &mut boundary, 1);
            execution.bind(
                recipe,
                site_id,
                GoalSite::bearer(route, &mut executor, SessionTokenPurpose::Refresh).unwrap(),
            );
            let GoalOutcome::Failed(failure) = engine.execute(
                GoalRequest {
                    goal,
                    recipe: RecipeSelection::RequireUnique,
                    inputs: GoalInputs::new(),
                },
                &mut execution,
            ) else {
                panic!("expected Failed for {goal:?}");
            };
            assert_eq!(
                crate::failure::goal_failure_session_kind(&failure),
                Some(CliSessionFailureKind::Transport),
                "is_clear={is_clear}"
            );
            let after = store.read_active().unwrap();
            assert_eq!(after.revision.epoch, r1.epoch);
            assert_eq!(after.revision.revision, r1.revision + 2);
            match after.value {
                Occupant::Session(s) => {
                    assert!(matches!(s.refresh_state(), RefreshState::Available(_)));
                }
                Occupant::Vacant => panic!("expected restored session for {goal:?}"),
            }
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let unknown_ep = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            while !buf.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                buf.push(byte[0]);
            }
            let body = r#"{"error":"Internal"}"#;
            write!(
                stream,
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(dir.path().to_owned());
        let session = bearer_session(&unknown_ep, "acc-u", Some("ref-u"));
        let r1 = store
            .replace_active(SessionRevision::ABSENT, Occupant::Session(session.clone()))
            .unwrap();
        let goal = GoalId::ComAtprotoServerRefreshSession;
        let recipes = candidates(goal, None);
        let endpoints = Endpoints {
            pds: unknown_ep.clone(),
            appview: unknown_ep,
        };
        let plans = plan_sites(&client, &recipes, Some(&session), &endpoints).unwrap();
        let ExecuteResult::Outcome(GoalOutcome::Failed(_)) = execute_once(
            &mut store,
            &engine,
            OAuthNetwork::Development,
            goal,
            RecipeSelection::RequireUnique,
            GoalInputs::new(),
            r1,
            Some(session),
            &plans,
            &[],
        )
        .unwrap() else {
            panic!("expected Failed");
        };
        server.join().unwrap();
        let after = store.read_active().unwrap();
        assert_eq!(after.revision.revision, r1.revision + 1);
        match after.value {
            Occupant::Session(s) => assert_eq!(s.refresh_state(), &RefreshState::Consumed),
            Occupant::Vacant => panic!("expected Consumed session"),
        }
    }

    #[test]
    fn single_transition_all_sites_consistent() {
        use neco_atproto::oauth::slot::{
            LogoutOutcomeKind, StoredStateDisposition, TransitionFailureKind,
        };

        let pre = plan_pre_consume(
            ConsumePurpose::Refresh,
            RereadOccupant::Session {
                same_revision: false,
                refresh: RefreshTokenState::Available,
            },
            StoreWriteOutcome::NotNeeded,
        );
        assert_eq!(pre.stored, StoredStateDisposition::Unchanged);
        assert_eq!(
            pre.step,
            neco_atproto::oauth::slot::PreConsumeStep::AlreadyRefreshed
        );

        let refresh_not_sent = plan_refresh_post(
            ExchangeDisposition::NotSent,
            StoreWriteOutcome::Succeeded,
            NoncePutOutcome::NoneOrOk,
        );
        assert_eq!(
            refresh_not_sent.stored,
            StoredStateDisposition::AvailableRestored
        );
        assert_eq!(
            refresh_not_sent.failure,
            Some(TransitionFailureKind::Transport)
        );

        let goal_clear_not_sent = plan_logout_post(
            ExchangeDisposition::NotSent,
            LogoutConfirmBranch::NonInteractive,
            StoreWriteOutcome::Succeeded,
            StoreWriteOutcome::NotNeeded,
        );
        assert_eq!(
            goal_clear_not_sent.stored,
            StoredStateDisposition::AvailableRestored
        );
        assert_eq!(
            goal_clear_not_sent.outcome,
            LogoutOutcomeKind::Failed(TransitionFailureKind::Transport)
        );

        let logout_declined = plan_logout_post(
            ExchangeDisposition::NotSent,
            LogoutConfirmBranch::Declined,
            StoreWriteOutcome::Succeeded,
            StoreWriteOutcome::NotNeeded,
        );
        assert_eq!(
            logout_declined.stored,
            StoredStateDisposition::AvailableRestored
        );
        assert_eq!(logout_declined.outcome, LogoutOutcomeKind::Cancelled);
    }
}
