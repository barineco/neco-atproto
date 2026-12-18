use neco_atproto::{
    client::{RefreshFailureOutcome, SdkCause, SdkFailure, SdkFailureKind},
    credentials::StoredSession,
    goals::{
        GoalBindingFailure, GoalFailure, GoalFailureCause, GoalNeedsInput, GoalProviderFailure,
        GoalRequirement,
    },
    oauth::{
        slot::UnknownDisposition, OAuthFailure, OAuthFailureKind, OAuthPredicate, OAuthStoreFailure,
    },
    refresh_exchange::{ChallengeObservation, NotSentFailure, Rejection, UnknownFailure},
    PolicyFailure,
};
use neco_atproto_cli_interaction::InputFailure;
use neco_atproto_identity::IdentityFailure;
use std::{error::Error, fmt, io, path::PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliSessionFailureKind {
    NotLoggedIn,
    MissingRefreshToken,
    RefreshConsumed,
    SessionSuperseded,
    RefreshViaRecipeOnly,
    EffectWithoutSession,
    Status,
    Schema,
    Transport,
    LockTimeout,
    StoreIo,
    SchemaVersion,
}

impl CliSessionFailureKind {
    pub const ALL: &'static [Self] = &[
        Self::NotLoggedIn,
        Self::MissingRefreshToken,
        Self::RefreshConsumed,
        Self::SessionSuperseded,
        Self::RefreshViaRecipeOnly,
        Self::EffectWithoutSession,
        Self::Status,
        Self::Schema,
        Self::Transport,
        Self::LockTimeout,
        Self::StoreIo,
        Self::SchemaVersion,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotLoggedIn => "not_logged_in",
            Self::MissingRefreshToken => "missing_refresh_token",
            Self::RefreshConsumed => "refresh_consumed",
            Self::SessionSuperseded => "session_superseded",
            Self::RefreshViaRecipeOnly => "refresh_via_recipe_only",
            Self::EffectWithoutSession => "effect_without_session",
            Self::Status => "status",
            Self::Schema => "schema",
            Self::Transport => "transport",
            Self::LockTimeout => "lock_timeout",
            Self::StoreIo => "store_io",
            Self::SchemaVersion => "schema_version",
        }
    }
}

#[derive(Debug)]
pub enum CliFailure {
    Usage(UsageFailure),
    Config(ConfigFailure),
    Session(SessionFailure),
    Sdk(SdkFailure),
    Identity(IdentityFailure),
    Goal(GoalFailure),
    GoalNeedsInput(GoalNeedsInput),
    Cancelled(String),
    Json {
        operation: &'static str,
        source: serde_json::Error,
    },
    Io {
        operation: &'static str,
        target: PathBuf,
        kind: io::ErrorKind,
    },
    Clock(std::time::SystemTimeError),
}

impl CliFailure {
    pub fn session_kind(&self) -> Option<CliSessionFailureKind> {
        match self {
            Self::Session(failure) => failure.kind(),
            Self::Sdk(failure) => sdk_failure_session_kind(failure),
            Self::Goal(failure) => goal_failure_session_kind(failure),
            Self::Usage(_)
            | Self::Config(_)
            | Self::Identity(_)
            | Self::GoalNeedsInput(_)
            | Self::Cancelled(_)
            | Self::Json { .. }
            | Self::Io { .. }
            | Self::Clock(_) => None,
        }
    }
}

#[derive(Debug)]
pub struct UsageFailure {
    pub command: String,
    pub detail: String,
    source: Option<Box<dyn Error + Send + Sync>>,
}

impl UsageFailure {
    pub fn new(command: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            command: command.into(),
            detail: detail.into(),
            source: None,
        }
    }

    pub fn with_source(mut self, source: impl Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }
}

#[derive(Debug)]
pub enum ConfigFailure {
    UnknownKey {
        key: String,
    },
    InvalidUrl {
        key: String,
        value: String,
        source: Box<dyn Error + Send + Sync>,
    },
    InvalidBool {
        key: String,
        value: String,
    },
    InvalidFile {
        path: PathBuf,
        detail: String,
    },
}

#[derive(Debug)]
pub enum SessionFailure {
    NotLoggedIn {
        command: &'static str,
        path: PathBuf,
    },
    MissingRefreshToken {
        command: &'static str,
        path: PathBuf,
    },
    RefreshConsumed {
        command: &'static str,
        path: PathBuf,
    },
    EffectWithoutSession {
        site: &'static str,
    },
    RefreshViaRecipeOnly,
    SchemaVersion {
        path: PathBuf,
        found: u8,
        expected: u8,
    },
    LoginWriteFailed {
        session: Box<StoredSession>,
        cause: OAuthStoreFailure,
    },
    Store(OAuthStoreFailure),
    Credential(OAuthFailure),
    Refresh(SdkFailure),
    OAuthRefresh(OAuthFailure),
    RefreshNotSent(NotSentFailure),
    RefreshRejected(Rejection),
    RefreshUnknown(UnknownFailure),
    RefreshChallenged(ChallengeObservation),
    Route(neco_atproto_xrpc::XrpcFailure),
    Input(InputFailure),
    Interrupted,
    EndOfInput,
    OAuthCallbackTimeout {
        timeout: std::time::Duration,
    },
}

impl SessionFailure {
    pub fn kind(&self) -> Option<CliSessionFailureKind> {
        match self {
            Self::NotLoggedIn { .. } => Some(CliSessionFailureKind::NotLoggedIn),
            Self::MissingRefreshToken { .. } => Some(CliSessionFailureKind::MissingRefreshToken),
            Self::RefreshConsumed { .. } => Some(CliSessionFailureKind::RefreshConsumed),
            Self::EffectWithoutSession { .. } => Some(CliSessionFailureKind::EffectWithoutSession),
            Self::RefreshViaRecipeOnly => Some(CliSessionFailureKind::RefreshViaRecipeOnly),
            Self::SchemaVersion { .. } => Some(CliSessionFailureKind::SchemaVersion),
            Self::LoginWriteFailed { cause, .. } | Self::Store(cause) => {
                Some(store_failure_session_kind(cause))
            }
            Self::Credential(failure) | Self::OAuthRefresh(failure) => {
                Some(oauth_failure_session_kind(failure))
            }
            Self::Refresh(failure) => sdk_failure_session_kind(failure),
            Self::RefreshNotSent(_) | Self::RefreshChallenged(_) => {
                Some(CliSessionFailureKind::Transport)
            }
            Self::RefreshRejected(_) => Some(CliSessionFailureKind::Status),
            Self::RefreshUnknown(failure) => {
                Some(match UnknownDisposition::from_cause(failure.cause) {
                    UnknownDisposition::Transport => CliSessionFailureKind::Transport,
                    UnknownDisposition::Status => CliSessionFailureKind::Status,
                    UnknownDisposition::Schema => CliSessionFailureKind::Schema,
                })
            }
            Self::Route(_)
            | Self::Input(_)
            | Self::Interrupted
            | Self::EndOfInput
            | Self::OAuthCallbackTimeout { .. } => None,
        }
    }
}

pub fn store_failure_session_kind(failure: &OAuthStoreFailure) -> CliSessionFailureKind {
    match failure {
        OAuthStoreFailure::Io { .. } | OAuthStoreFailure::InvalidBytes => {
            CliSessionFailureKind::StoreIo
        }
        OAuthStoreFailure::LockTimedOut { .. } => CliSessionFailureKind::LockTimeout,
        OAuthStoreFailure::Superseded { .. } => CliSessionFailureKind::SessionSuperseded,
    }
}

pub fn oauth_failure_session_kind(failure: &OAuthFailure) -> CliSessionFailureKind {
    match failure.kind {
        OAuthFailureKind::Superseded => CliSessionFailureKind::SessionSuperseded,
        OAuthFailureKind::LockTimedOut => CliSessionFailureKind::LockTimeout,
        OAuthFailureKind::MissingSession => CliSessionFailureKind::NotLoggedIn,
        OAuthFailureKind::Consumed => CliSessionFailureKind::RefreshConsumed,
        OAuthFailureKind::Store => CliSessionFailureKind::StoreIo,
        OAuthFailureKind::Predicate(OAuthPredicate::Status) => CliSessionFailureKind::Status,
        OAuthFailureKind::Predicate(OAuthPredicate::Refresh) => {
            CliSessionFailureKind::MissingRefreshToken
        }
        OAuthFailureKind::Predicate(_) | OAuthFailureKind::Decode => CliSessionFailureKind::Schema,
        OAuthFailureKind::Http
        | OAuthFailureKind::Dns
        | OAuthFailureKind::Address
        | OAuthFailureKind::Deadline
        | OAuthFailureKind::Cancelled
        | OAuthFailureKind::Clock
        | OAuthFailureKind::Entropy
        | OAuthFailureKind::Identity
        | OAuthFailureKind::Crypto
        | OAuthFailureKind::Configuration => CliSessionFailureKind::Transport,
    }
}

pub fn sdk_failure_session_kind(failure: &SdkFailure) -> Option<CliSessionFailureKind> {
    match failure.cause() {
        SdkCause::Refresh { outcome, .. } => Some(match outcome {
            RefreshFailureOutcome::NotSent(_) => CliSessionFailureKind::Transport,
            RefreshFailureOutcome::Rejected(_) => CliSessionFailureKind::Status,
            RefreshFailureOutcome::Unknown(unknown) => {
                match UnknownDisposition::from_cause(unknown.cause) {
                    UnknownDisposition::Transport => CliSessionFailureKind::Transport,
                    UnknownDisposition::Status => CliSessionFailureKind::Status,
                    UnknownDisposition::Schema => CliSessionFailureKind::Schema,
                }
            }
        }),
        SdkCause::Store(store) => Some(store_failure_session_kind(store)),
        SdkCause::OAuth(oauth) => Some(oauth_failure_session_kind(oauth)),
        SdkCause::Policy(PolicyFailure::Purpose) => {
            Some(CliSessionFailureKind::RefreshViaRecipeOnly)
        }
        SdkCause::Policy(PolicyFailure::Token) => Some(CliSessionFailureKind::MissingRefreshToken),
        SdkCause::Execution(_) => Some(CliSessionFailureKind::Transport),
        SdkCause::Wire(_) | SdkCause::Runtime(_) => Some(CliSessionFailureKind::Schema),
        SdkCause::Xrpc(_) => Some(match failure.kind {
            SdkFailureKind::DeclaredRemote | SdkFailureKind::UnknownRemote => {
                CliSessionFailureKind::Status
            }
            SdkFailureKind::MalformedRemote | SdkFailureKind::Wire => CliSessionFailureKind::Schema,
            _ => CliSessionFailureKind::Transport,
        }),
        SdkCause::Policy(_)
        | SdkCause::LexiconInitialization(_)
        | SdkCause::AdapterInitialization(_) => match failure.kind {
            SdkFailureKind::DeclaredRemote | SdkFailureKind::UnknownRemote => {
                Some(CliSessionFailureKind::Status)
            }
            SdkFailureKind::MalformedRemote => Some(CliSessionFailureKind::Schema),
            _ => None,
        },
    }
}

pub fn goal_failure_session_kind(failure: &GoalFailure) -> Option<CliSessionFailureKind> {
    let provider = match failure.cause() {
        GoalFailureCause::Provider(cause) => Some(cause),
        GoalFailureCause::Execution(cause) => cause.provider(),
        _ => None,
    }?;
    match provider {
        GoalProviderFailure::Sdk(sdk) => sdk_failure_session_kind(sdk),
        GoalProviderFailure::Credential(oauth) => Some(oauth_failure_session_kind(oauth)),
        GoalProviderFailure::Store(store) => Some(store_failure_session_kind(store)),
        GoalProviderFailure::Binding(GoalBindingFailure::MissingSession) => {
            Some(CliSessionFailureKind::NotLoggedIn)
        }
        GoalProviderFailure::Binding(GoalBindingFailure::MissingRefreshToken(_)) => {
            Some(CliSessionFailureKind::MissingRefreshToken)
        }
        GoalProviderFailure::Binding(GoalBindingFailure::RefreshConsumed(_)) => {
            Some(CliSessionFailureKind::RefreshConsumed)
        }
        GoalProviderFailure::Binding(GoalBindingFailure::EffectWithoutSession(_)) => {
            Some(CliSessionFailureKind::EffectWithoutSession)
        }
        GoalProviderFailure::Binding(_)
        | GoalProviderFailure::Policy(_)
        | GoalProviderFailure::PolicyCause { .. }
        | GoalProviderFailure::Receipt { .. } => None,
    }
}

impl fmt::Display for SessionFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLoggedIn { command, path } => write!(
                formatter,
                "not logged in: {command} requires an active account\nsession file: {}\nlog in with: neco-atproto-cli login HANDLE or neco-atproto-cli login app-password IDENTIFIER",
                path.display()
            ),
            Self::MissingRefreshToken { command, path } => write!(
                formatter,
                "missing refresh token: {command} requires a refresh token at {}; log in again",
                path.display()
            ),
            Self::RefreshConsumed { command, path } => write!(
                formatter,
                "refresh_consumed: {command} cannot refresh because the refresh token at {} was already consumed; log in again",
                path.display()
            ),
            Self::EffectWithoutSession { site } => write!(
                formatter,
                "effect_without_session: effect at site {site} requires an active session"
            ),
            Self::RefreshViaRecipeOnly => {
                formatter.write_str("refresh_via_recipe_only: refresh operation must run via recipe")
            }
            Self::SchemaVersion {
                path,
                found,
                expected,
            } => write!(
                formatter,
                "unsupported session schema version {found} (expected {expected}) at {}; log in again",
                path.display()
            ),
            Self::LoginWriteFailed { session, cause } => write!(
                formatter,
                "session received for did={} but saving failed: {cause}",
                session.binding().did().as_str()
            ),
            Self::Refresh(failure) => {
                write!(formatter, "session refresh failed: {failure}; log in again")
            }
            Self::OAuthRefresh(failure) => {
                write!(formatter, "session refresh failed: {failure}; log in again")
            }
            Self::RefreshNotSent(failure) => {
                write!(formatter, "session refresh failed: {failure}; log in again")
            }
            Self::RefreshRejected(rejection) => {
                write!(formatter, "session refresh failed: {rejection}; log in again")
            }
            Self::RefreshUnknown(failure) => {
                write!(formatter, "session refresh failed: {failure}; log in again")
            }
            Self::RefreshChallenged(observation) => {
                write!(formatter, "session refresh failed: {observation}; log in again")
            }
            Self::Store(failure) => failure.fmt(formatter),
            Self::Credential(failure) => failure.fmt(formatter),
            Self::Route(failure) => failure.fmt(formatter),
            Self::Input(failure) => failure.fmt(formatter),
            Self::Interrupted => formatter.write_str("password input interrupted"),
            Self::EndOfInput => formatter.write_str("password input ended"),
            Self::OAuthCallbackTimeout { timeout } => write!(
                formatter,
                "OAuth callback wait exceeded {} seconds",
                timeout.as_secs_f64()
            ),
        }
    }
}

impl Error for SessionFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::LoginWriteFailed { cause, .. } | Self::Store(cause) => Some(cause),
            Self::Refresh(failure) => Some(failure),
            Self::OAuthRefresh(failure) => Some(failure),
            Self::RefreshNotSent(failure) => Some(failure),
            Self::RefreshRejected(rejection) => Some(rejection),
            Self::RefreshUnknown(failure) => Some(failure),
            Self::RefreshChallenged(observation) => Some(observation),
            Self::Credential(failure) => Some(failure),
            Self::Route(failure) => Some(failure),
            Self::Input(failure) => Some(failure),
            Self::NotLoggedIn { .. }
            | Self::MissingRefreshToken { .. }
            | Self::RefreshConsumed { .. }
            | Self::EffectWithoutSession { .. }
            | Self::RefreshViaRecipeOnly
            | Self::SchemaVersion { .. }
            | Self::Interrupted
            | Self::EndOfInput
            | Self::OAuthCallbackTimeout { .. } => None,
        }
    }
}

impl fmt::Display for UsageFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let syntax =
            crate::command::find(&self.command).map_or("help [COMMAND]", |command| command.syntax);
        write!(
            formatter,
            "{}: {}\nusage: neco-atproto-cli {syntax}",
            self.command, self.detail
        )
    }
}

impl fmt::Display for ConfigFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKey { key } => crate::command::usage(
                "config",
                &format!("unknown key: {key}; expected appview-endpoint, pds-endpoint, plc-directory, or confirm-post"),
            )
            .fmt(formatter),
            Self::InvalidUrl { key, value, .. } => crate::command::usage(
                "config",
                &format!("invalid URL for {key}: {value}; expected an absolute HTTP or HTTPS URL with a host, only the root path, and no credentials, query, or fragment"),
            )
            .fmt(formatter),
            Self::InvalidBool { key, value } => crate::command::usage(
                "config",
                &format!("invalid value for {key}: {value}; expected true or false"),
            )
            .fmt(formatter),
            Self::InvalidFile { path, detail } => {
                write!(formatter, "invalid config file {}: {detail}", path.display())
            }
        }
    }
}

impl fmt::Display for CliFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(failure) => failure.fmt(formatter),
            Self::Config(failure) => failure.fmt(formatter),
            Self::Session(failure) => failure.fmt(formatter),
            Self::Sdk(failure) => failure.fmt(formatter),
            Self::Identity(failure) => failure.fmt(formatter),
            Self::Goal(failure) => failure.fmt(formatter),
            Self::Cancelled(message) => formatter.write_str(message),
            Self::GoalNeedsInput(needs) => {
                write!(
                    formatter,
                    "goal {} needs more input; no request was sent",
                    needs.goal.as_str()
                )?;
                for candidate in &needs.candidates {
                    let mut missing: Vec<String> = Vec::new();
                    for text in candidate.missing.iter().map(requirement) {
                        if !missing.contains(&text) {
                            missing.push(text);
                        }
                    }
                    write!(
                        formatter,
                        "\n  recipe {}: {}",
                        candidate.recipe.as_str(),
                        missing.join(", ")
                    )?;
                }
                Ok(())
            }
            Self::Json { operation, source } => write!(formatter, "{operation}: {source}"),
            Self::Io {
                operation,
                target,
                kind,
            } => {
                write!(formatter, "{operation} {}: {kind}", target.display())
            }
            Self::Clock(source) => write!(formatter, "system clock precedes Unix epoch: {source}"),
        }
    }
}

impl Error for UsageFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.source
            .as_deref()
            .map(|err| err as &(dyn Error + 'static))
    }
}

impl Error for ConfigFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidUrl { source, .. } => Some(source.as_ref()),
            _ => None,
        }
    }
}

impl Error for CliFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Usage(failure) => Some(failure),
            Self::Config(failure) => Some(failure),
            Self::Session(failure) => Some(failure),
            Self::Sdk(failure) => Some(failure),
            Self::Identity(failure) => Some(failure),
            Self::Goal(failure) => Some(failure),
            Self::GoalNeedsInput(_) | Self::Cancelled(_) => None,
            Self::Json { source, .. } => Some(source),
            Self::Io { .. } => None,
            Self::Clock(source) => Some(source),
        }
    }
}

fn requirement(requirement: &GoalRequirement) -> String {
    match requirement {
        GoalRequirement::Port(port) => format!("input {port}"),
        GoalRequirement::Site(site) => format!("connection for site {site}"),
        GoalRequirement::Session => "an active session".into(),
        GoalRequirement::ServiceCredential => "a service credential".into(),
        GoalRequirement::VideoContract => "a video upload contract".into(),
        GoalRequirement::MediaType(site) => format!("--media-type {site}=TYPE"),
        GoalRequirement::RequiresBearerRefresh { observed } => {
            format!("an app-password session (active session is {observed:?})")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto::oauth::{slot::SessionRevision, store::OAuthStoreOperation};
    use neco_atproto_core::Did;
    use std::time::Duration;

    #[test]
    fn closed_enums() {
        let mut labels = Vec::new();
        for kind in CliSessionFailureKind::ALL {
            let label = match kind {
                CliSessionFailureKind::NotLoggedIn => "not_logged_in",
                CliSessionFailureKind::MissingRefreshToken => "missing_refresh_token",
                CliSessionFailureKind::RefreshConsumed => "refresh_consumed",
                CliSessionFailureKind::SessionSuperseded => "session_superseded",
                CliSessionFailureKind::RefreshViaRecipeOnly => "refresh_via_recipe_only",
                CliSessionFailureKind::EffectWithoutSession => "effect_without_session",
                CliSessionFailureKind::Status => "status",
                CliSessionFailureKind::Schema => "schema",
                CliSessionFailureKind::Transport => "transport",
                CliSessionFailureKind::LockTimeout => "lock_timeout",
                CliSessionFailureKind::StoreIo => "store_io",
                CliSessionFailureKind::SchemaVersion => "schema_version",
            };
            assert_eq!(kind.as_str(), label);
            labels.push(label);
        }
        assert_eq!(labels.len(), 12);
    }

    #[test]
    fn closed_failure_kinds() {
        let actual: Vec<&str> = CliSessionFailureKind::ALL
            .iter()
            .map(|k| k.as_str())
            .collect();
        assert_eq!(
            actual,
            vec![
                "not_logged_in",
                "missing_refresh_token",
                "refresh_consumed",
                "session_superseded",
                "refresh_via_recipe_only",
                "effect_without_session",
                "status",
                "schema",
                "transport",
                "lock_timeout",
                "store_io",
                "schema_version",
            ]
        );
        assert_eq!(
            SessionFailure::NotLoggedIn {
                command: "whoami",
                path: PathBuf::from("active.json"),
            }
            .kind(),
            Some(CliSessionFailureKind::NotLoggedIn)
        );
        assert_eq!(
            SessionFailure::MissingRefreshToken {
                command: "read",
                path: PathBuf::from("active.json"),
            }
            .kind(),
            Some(CliSessionFailureKind::MissingRefreshToken)
        );
        assert_eq!(
            SessionFailure::RefreshConsumed {
                command: "read",
                path: PathBuf::from("active.json"),
            }
            .kind(),
            Some(CliSessionFailureKind::RefreshConsumed)
        );
        assert_eq!(
            SessionFailure::Store(OAuthStoreFailure::superseded(
                SessionRevision::ABSENT,
                SessionRevision::new(1, 1)
            ))
            .kind(),
            Some(CliSessionFailureKind::SessionSuperseded)
        );
        assert_eq!(
            SessionFailure::RefreshViaRecipeOnly.kind(),
            Some(CliSessionFailureKind::RefreshViaRecipeOnly)
        );
        assert_eq!(
            SessionFailure::EffectWithoutSession { site: "refresh" }.kind(),
            Some(CliSessionFailureKind::EffectWithoutSession)
        );
        assert_eq!(
            SessionFailure::Store(OAuthStoreFailure::lock_timed_out(
                PathBuf::from(".refresh.lock"),
                Duration::from_secs(30)
            ))
            .kind(),
            Some(CliSessionFailureKind::LockTimeout)
        );
        assert_eq!(
            SessionFailure::Store(OAuthStoreFailure::io(
                OAuthStoreOperation::Save,
                io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
            ))
            .kind(),
            Some(CliSessionFailureKind::StoreIo)
        );
        assert_eq!(
            SessionFailure::SchemaVersion {
                path: PathBuf::from("active.json"),
                found: 1,
                expected: 2,
            }
            .kind(),
            Some(CliSessionFailureKind::SchemaVersion)
        );
    }

    #[test]
    fn secret_tokens_unexposed_in_failures() {
        let access = "cli-secret-access-token-marker";
        let refresh = "cli-secret-refresh-token-marker";
        let session = StoredSession::bearer(
            Did::new("did:plc:abcdefghijklmnopqrstuvwx").unwrap(),
            neco_atproto::HttpUrl::parse("http://127.0.0.1:2583").unwrap(),
            access.into(),
            Some(refresh.into()),
        )
        .unwrap();
        let failures = [
            CliFailure::Session(SessionFailure::LoginWriteFailed {
                session: Box::new(session),
                cause: OAuthStoreFailure::io(
                    OAuthStoreOperation::Save,
                    io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
                ),
            }),
            CliFailure::Session(SessionFailure::SchemaVersion {
                path: PathBuf::from("/tmp/active.json"),
                found: 1,
                expected: 2,
            }),
            CliFailure::Session(SessionFailure::Store(OAuthStoreFailure::lock_timed_out(
                PathBuf::from("/tmp/.refresh.lock"),
                Duration::from_secs(30),
            ))),
        ];
        for failure in failures {
            let debug = format!("{failure:?}");
            let display = format!("{failure}");
            assert!(!debug.contains(access));
            assert!(!debug.contains(refresh));
            assert!(!display.contains(access));
            assert!(!display.contains(refresh));
        }
    }
}
