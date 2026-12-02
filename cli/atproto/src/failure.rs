use neco_atproto::{
    client::SdkFailure,
    goals::{GoalFailure, GoalNeedsInput, GoalRequirement},
    oauth::{OAuthFailure, OAuthStoreFailure},
};
use neco_atproto_cli_interaction::InputFailure;
use neco_atproto_identity::IdentityFailure;
use std::{error::Error, fmt, io, path::PathBuf};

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
}

#[derive(Debug)]
pub struct UsageFailure {
    pub command: String,
    pub detail: String,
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
    MissingField {
        field: &'static str,
    },
    NotLoggedIn {
        command: &'static str,
        path: PathBuf,
    },
    Store(OAuthStoreFailure),
    Credential(OAuthFailure),
    Refresh(SdkFailure),
    OAuthRefresh(OAuthFailure),
    Route(neco_atproto_xrpc::XrpcFailure),
    Input(InputFailure),
    Interrupted,
    EndOfInput,
    OAuthCallbackTimeout {
        timeout: std::time::Duration,
    },
}

impl fmt::Display for SessionFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingField { field } => write!(
                formatter,
                "session response is missing string field {field}"
            ),
            Self::NotLoggedIn { command, path } => write!(
                formatter,
                "not logged in: {command} requires an active account\nsession file: {}\nlog in with: neco-atproto-cli login HANDLE or neco-atproto-cli login app-password IDENTIFIER",
                path.display()
            ),
            Self::Refresh(failure) => write!(formatter, "session refresh failed: {failure}; log in again"),
            Self::OAuthRefresh(failure) => write!(formatter, "session refresh failed: {failure}; log in again"),
            Self::Store(failure) => failure.fmt(formatter),
            Self::Credential(failure) => failure.fmt(formatter),
            Self::Route(failure) => failure.fmt(formatter),
            Self::Input(failure) => failure.fmt(formatter),
            Self::Interrupted => formatter.write_str("password input interrupted"),
            Self::EndOfInput => formatter.write_str("password input ended"),
            Self::OAuthCallbackTimeout { timeout } => write!(formatter, "OAuth callback wait exceeded {} seconds", timeout.as_secs_f64()),
        }
    }
}

impl Error for SessionFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Store(failure) => Some(failure),
            Self::Refresh(failure) => Some(failure),
            Self::OAuthRefresh(failure) => Some(failure),
            Self::Credential(failure) => Some(failure),
            Self::Route(failure) => Some(failure),
            _ => None,
        }
    }
}

impl From<SessionFailure> for CliFailure {
    fn from(failure: SessionFailure) -> Self {
        Self::Session(failure)
    }
}

impl From<SdkFailure> for CliFailure {
    fn from(failure: SdkFailure) -> Self {
        Self::Sdk(failure)
    }
}

impl From<IdentityFailure> for CliFailure {
    fn from(failure: IdentityFailure) -> Self {
        Self::Identity(failure)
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
            ).fmt(formatter),
            Self::InvalidUrl { key, value, .. } => crate::command::usage(
                "config",
                &format!("invalid URL for {key}: {value}; expected an absolute HTTP or HTTPS URL with a host, only the root path, and no credentials, query, or fragment"),
            ).fmt(formatter),
            Self::InvalidBool { key, value } => crate::command::usage(
                "config",
                &format!("invalid value for {key}: {value}; expected true or false"),
            )
            .fmt(formatter),
            Self::InvalidFile { path, detail } => {
                write!(
                    formatter,
                    "invalid config file {}: {detail}",
                    path.display()
                )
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
        }
    }
}

impl Error for UsageFailure {}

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

impl From<UsageFailure> for CliFailure {
    fn from(failure: UsageFailure) -> Self {
        Self::Usage(failure)
    }
}

impl From<ConfigFailure> for CliFailure {
    fn from(failure: ConfigFailure) -> Self {
        Self::Config(failure)
    }
}
