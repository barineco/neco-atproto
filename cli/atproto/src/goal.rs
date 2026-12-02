use crate::{
    command::usage,
    config, environment,
    failure::{CliFailure, SessionFailure},
    identity,
    session_context::{refresh, sdk_token_expired},
    session_store::FileSessionStore,
};
use neco_atproto::{
    credentials::{SessionCredential, StoredSession},
    goals::{
        GoalEffect, GoalEngine, GoalExecution, GoalFailure, GoalFailureCause, GoalId, GoalInput,
        GoalInputs, GoalOutcome, GoalProviderFailure, GoalRequest, GoalSite, GoalValueView,
        PortOwnership, RecipeId, RecipeSelection,
    },
    oauth::{OAuthExecutionControl, OAuthHttpClient, OAuthNetwork, OAuthSessionStore},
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

fn run(
    goal: GoalId,
    recipe: Option<RecipeId>,
    inputs: &[(String, GoalInputSource)],
    media_types: &[(String, String)],
    output: Option<&Path>,
) -> Result<String, CliFailure> {
    let mut store = FileSessionStore::from_environment()?;
    let network = environment::configured()?.1;
    let client = Client::new()?;
    let engine = GoalEngine::new(&client).map_err(CliFailure::Goal)?;
    let recipes = candidates(goal, recipe);
    let goal_inputs = goal_inputs(&engine, &recipes, inputs)?;
    for (site, _) in media_types {
        if !recipes
            .iter()
            .any(|recipe| recipe.sites().iter().any(|known| known.id == site))
        {
            return Err(usage(
                "goal",
                &format!("unknown site {site}; use goal to list each recipe's sites"),
            )
            .into());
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
        let session = active_session(&mut store, network)?;
        let plans = plan_sites(&client, &recipes, session.as_ref(), &endpoints)?;
        let (outcome, session) = execute_once(
            &engine,
            network,
            goal,
            selection,
            goal_inputs.clone(),
            session,
            &plans,
            media_types,
        )?;
        persist(&mut store, &outcome, session.as_ref())?;
        match outcome {
            GoalOutcome::Failed(failure) if !refreshed && expired(&failure) => {
                refresh(&mut store, "goal", network)?;
                refreshed = true;
            }
            outcome => return display(&engine, outcome, output.as_mut()),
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
            return Err(usage(
                "goal",
                &format!("unknown input port {port}; use goal to list each recipe's input ports"),
            )
            .into());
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

fn active_session(
    store: &mut FileSessionStore,
    network: OAuthNetwork,
) -> Result<Option<StoredSession>, CliFailure> {
    match store.active_session("goal", network) {
        Ok(session) => Ok(Some(session)),
        Err(SessionFailure::NotLoggedIn { .. }) => Ok(None),
        Err(failure) => Err(failure.into()),
    }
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

enum SiteResource {
    Executor(HttpHostAdapter),
    OAuth(OAuthHttpClient, FileSessionStore),
}

#[allow(clippy::too_many_arguments)]
fn execute_once(
    engine: &GoalEngine<'_>,
    network: OAuthNetwork,
    goal: GoalId,
    recipe: RecipeSelection,
    inputs: GoalInputs,
    mut session: Option<StoredSession>,
    plans: &[SitePlan],
    media_types: &[(String, String)],
) -> Result<(GoalOutcome, Option<StoredSession>), CliFailure> {
    let mut resources = plans
        .iter()
        .map(|plan| match plan.kind {
            SiteKind::OAuth => Ok(SiteResource::OAuth(
                OAuthHttpClient::new(
                    network,
                    neco_atproto::xrpc_http_configuration(),
                    Duration::from_secs(30),
                )
                .map_err(SessionFailure::Credential)?,
                FileSessionStore::from_environment()?,
            )),
            _ => Ok(SiteResource::Executor(identity::xrpc_executor(
                &plan.endpoint,
            ))),
        })
        .collect::<Result<Vec<_>, CliFailure>>()?;
    let mut service = None;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs());
    let outcome = {
        let mut execution = GoalExecution::new(&mut session, &mut service, now);
        for (plan, resource) in plans.iter().zip(resources.iter_mut()) {
            let route =
                RouteSelection::for_operation(site_operation(plan), &plan.endpoint, plan.role)
                    .map_err(SessionFailure::Route)?;
            let site = match (plan.kind, resource) {
                (SiteKind::Anonymous, SiteResource::Executor(executor)) => {
                    GoalSite::anonymous(route, executor)
                }
                (SiteKind::Bearer(purpose), SiteResource::Executor(executor)) => {
                    GoalSite::bearer(route, executor, purpose)
                }
                (_, SiteResource::OAuth(http, store)) => GoalSite::oauth(
                    route,
                    http,
                    store as &mut dyn OAuthSessionStore,
                    OAuthExecutionControl::default(),
                ),
                (SiteKind::OAuth, SiteResource::Executor(_)) => {
                    unreachable!("OAuth sites own an OAuth resource")
                }
            }?;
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
    Ok((outcome, session))
}

fn site_operation(plan: &SitePlan) -> &'static str {
    plan.recipe
        .sites()
        .iter()
        .find(|site| site.id == plan.site)
        .map_or("", |site| site.operation)
}

fn persist(
    store: &mut FileSessionStore,
    outcome: &GoalOutcome,
    session: Option<&StoredSession>,
) -> Result<(), CliFailure> {
    let effects = match outcome {
        GoalOutcome::Completed(response) => response.effects.as_slice(),
        GoalOutcome::Failed(failure) => failure.effects(),
        GoalOutcome::NeedsInput(_) => &[],
    };
    for effect in effects {
        match (effect, session) {
            (
                GoalEffect::SessionInstalled { .. } | GoalEffect::SessionRefreshed { .. },
                Some(session),
            ) => {
                let bytes = session.encode().map_err(SessionFailure::Credential)?;
                store
                    .save(&session.store_key(), &bytes)
                    .map_err(SessionFailure::Store)?;
            }
            (GoalEffect::SessionCleared { .. }, _) => {
                store.remove_active().map_err(SessionFailure::Store)?
            }
            _ => {}
        }
    }
    Ok(())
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
        let client = Client::new()?;
        let engine = GoalEngine::new(&client).map_err(CliFailure::Goal)?;
        let goal = GoalId::parse("com.atproto.identity.resolveHandle").unwrap();
        let recipes = candidates(goal, None);
        let goal_inputs = goal_inputs(&engine, &recipes, inputs)?;
        let endpoints = Endpoints {
            pds: endpoint.into(),
            appview: endpoint.into(),
        };
        let plans = plan_sites(&client, &recipes, None, &endpoints)?;
        let (outcome, _) = execute_once(
            &engine,
            OAuthNetwork::Development,
            goal,
            RecipeSelection::RequireUnique,
            goal_inputs,
            None,
            &plans,
            &[],
        )?;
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
}
