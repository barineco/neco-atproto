#![allow(clippy::result_large_err, clippy::large_enum_variant)]

pub mod command_table;
pub mod completions;
pub mod invocation;
pub mod output;

use std::{
    io::{self, Read, Write},
    net::{AddrParseError, TcpStream},
    num::ParseIntError,
    str::Utf8Error,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use crate::command_table::ReplCommand;
use neco_atproto::{
    lexicon, sdk, xrpc_http_configuration, Client, ExecutionContext, RouteRole, RouteSelection,
    SdkFailure,
};
use neco_atproto_cli_interaction::{
    interruptible, lifecycle, read_hidden_secret, run_repl_with, split_shell_words,
    stdin_is_terminal, InputEvent, InputFailure, ProcessResult, ReplContext, ReplDecision,
    ReplFailure,
};
use neco_atproto_pds::{
    LocalPdsLaunch, LocalPdsRuntime, LocalPdsStorage, PdsRuntimeFailure, RunningLocalPds,
};
use neco_atproto_xrpc::{HttpHostAdapter, XrpcFailure};

#[derive(Debug)]
pub enum CliFailure {
    Usage(invocation::InvocationFailure),
    Runtime(RuntimeFailure),
}

#[derive(Debug)]
pub enum UsageFailure {
    StatusArguments,
    MissingCommand,
    UnknownReplCommand { command: String },
    UnexpectedArguments { command: String },
    EmptyPassword,
    AccountCreationCancelled,
    PasswordInputEnded,
}

impl std::fmt::Display for UsageFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StatusArguments => {
                formatter.write_str("status accepts only optional --verbose (-v)")
            }
            Self::MissingCommand => formatter.write_str("command is required"),
            Self::UnknownReplCommand { command } => {
                write!(formatter, "unknown command: {command}; run help")
            }
            Self::UnexpectedArguments { command } => {
                write!(formatter, "{command} accepts no arguments")
            }
            Self::EmptyPassword => formatter.write_str("password is empty"),
            Self::AccountCreationCancelled => {
                formatter.write_str("account creation cancelled by Ctrl-C")
            }
            Self::PasswordInputEnded => formatter.write_str("password input ended"),
        }
    }
}

impl std::error::Error for UsageFailure {}

#[derive(Debug)]
pub enum HttpFailure {
    MissingStatusLine,
    InvalidStatusLineUtf8 {
        source: Utf8Error,
    },
    InvalidStatusLine {
        line: String,
    },
    InvalidStatusCode {
        status: String,
        source: ParseIntError,
    },
    InvalidAddress {
        authority: String,
        source: AddrParseError,
    },
    Connect {
        authority: String,
        source: io::Error,
    },
    Configure {
        authority: String,
        source: io::Error,
    },
    Write {
        authority: String,
        source: io::Error,
    },
    Read {
        authority: String,
        source: io::Error,
    },
}

impl std::fmt::Display for HttpFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingStatusLine => {
                formatter.write_str("response did not contain an HTTP status line")
            }
            Self::InvalidStatusLineUtf8 { .. } => {
                formatter.write_str("response status line was not UTF-8")
            }
            Self::InvalidStatusLine { line } => {
                write!(formatter, "invalid HTTP status line: {line}")
            }
            Self::InvalidStatusCode { status, .. } => {
                write!(formatter, "invalid HTTP status: {status}")
            }
            Self::InvalidAddress { authority, source } => {
                write!(formatter, "invalid endpoint address {authority}: {source}")
            }
            Self::Connect { authority, source } => {
                write!(formatter, "connect {authority}: {source}")
            }
            Self::Configure { authority, source } => {
                write!(formatter, "configure {authority}: {source}")
            }
            Self::Write { authority, source } => {
                write!(formatter, "write {authority}: {source}")
            }
            Self::Read { authority, source } => {
                write!(formatter, "read {authority}: {source}")
            }
        }
    }
}

impl std::error::Error for HttpFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidStatusLineUtf8 { source } => Some(source),
            Self::InvalidStatusCode { source, .. } => Some(source),
            Self::InvalidAddress { source, .. } => Some(source),
            Self::Connect { source, .. }
            | Self::Configure { source, .. }
            | Self::Write { source, .. }
            | Self::Read { source, .. } => Some(source),
            Self::MissingStatusLine | Self::InvalidStatusLine { .. } => None,
        }
    }
}

#[derive(Debug)]
pub enum ServeFailure {
    Runtime(PdsRuntimeFailure),
    ReadinessFailed {
        endpoint: String,
        observation: Box<ProbeObservation>,
    },
    ReadinessCleanupFailed {
        endpoint: String,
        observation: Box<ProbeObservation>,
        cleanup: PdsRuntimeFailure,
    },
}

impl std::fmt::Display for ServeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Runtime(error) => error.fmt(formatter),
            Self::ReadinessFailed {
                endpoint,
                observation,
            } => write!(
                formatter,
                "readiness probe for {endpoint} failed: {observation}"
            ),
            Self::ReadinessCleanupFailed {
                endpoint,
                observation,
                cleanup,
            } => write!(
                formatter,
                "readiness probe for {endpoint} failed: {observation}; cleanup failed: {cleanup}"
            ),
        }
    }
}

impl std::error::Error for ServeFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Runtime(error) => Some(error),
            Self::ReadinessFailed { observation, .. } => match observation.as_ref() {
                ProbeObservation::CommunicationFailure(error) => Some(error),
                ProbeObservation::HttpStatus(_) => None,
            },
            Self::ReadinessCleanupFailed { cleanup, .. } => Some(cleanup),
        }
    }
}

#[derive(Debug)]
pub enum RuntimeFailure {
    Sdk { host: String, source: SdkFailure },
    Route { host: String, source: XrpcFailure },
    Input(InputFailure),
    Usage(UsageFailure),
    Endpoint { endpoint: String },
    Http(HttpFailure),
    Serve(ServeFailure),
    Output { source: io::Error },
}

impl RuntimeFailure {
    pub fn sdk_failure(&self) -> Option<&SdkFailure> {
        match self {
            Self::Sdk { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl std::fmt::Display for RuntimeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sdk { host, source } => {
                formatter.write_str(&output::operation_failure(host, source))
            }
            Self::Route { host, source } => {
                write!(formatter, "invalid PDS host {host}: {source}")
            }
            Self::Input(error) => match error {
                InputFailure::TerminalMode => {
                    formatter.write_str("password requires an interactive terminal")
                }
                other => other.fmt(formatter),
            },
            Self::Usage(error) => error.fmt(formatter),
            Self::Endpoint { endpoint } => {
                write!(formatter, "unsupported endpoint scheme: {endpoint}")
            }
            Self::Http(error) => error.fmt(formatter),
            Self::Serve(error) => error.fmt(formatter),
            Self::Output { source } => {
                write!(formatter, "interactive output cannot be written: {source}")
            }
        }
    }
}

impl std::error::Error for RuntimeFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sdk { source, .. } => Some(source),
            Self::Route { source, .. } => Some(source),
            Self::Input(error) => Some(error),
            Self::Usage(error) => Some(error),
            Self::Endpoint { .. } => None,
            Self::Http(error) => Some(error),
            Self::Serve(error) => Some(error),
            Self::Output { source } => Some(source),
        }
    }
}

impl std::fmt::Display for CliFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Usage(error) => error.fmt(formatter),
            Self::Runtime(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for CliFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Usage(error) => Some(error),
            Self::Runtime(error) => Some(error),
        }
    }
}

impl CliFailure {
    pub fn message(&self) -> String {
        self.to_string()
    }
}

pub fn version_text() -> String {
    let source_revision = option_env!("NECO_ATPROTO_SOURCE_REVISION")
        .filter(|value| !value.is_empty())
        .unwrap_or("unknown");
    let build_profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    format!(
        "{} {} source_revision={} profile={}",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        source_revision,
        build_profile
    )
}

pub fn run(arguments: Vec<String>) -> Result<String, CliFailure> {
    let invocation = invocation::parse_with_terminal(&arguments, stdin_is_terminal())
        .map_err(CliFailure::Usage)?;
    match invocation {
        invocation::Invocation::Repl => repl().map_err(CliFailure::Runtime),
        invocation::Invocation::Help => Ok(command_table::help_text()),
        invocation::Invocation::Version => Ok(version_text()),
        invocation::Invocation::CompletionsFish => Ok(completions::fish()),
        invocation::Invocation::Serve(value) => {
            serve_foreground(value).map_err(CliFailure::Runtime)
        }
        invocation::Invocation::CreateAccount(value) => {
            create_account_direct(value).map_err(CliFailure::Runtime)
        }
    }
}

fn emit_error(value: &str) -> Result<(), RuntimeFailure> {
    let mut errors = io::stderr().lock();
    writeln!(errors, "{value}").map_err(|source| RuntimeFailure::Output { source })
}

fn emit_output(value: &str) -> Result<(), RuntimeFailure> {
    let mut output = io::stdout().lock();
    writeln!(output, "{value}").map_err(|source| RuntimeFailure::Output { source })
}

fn storage(invocation: &invocation::ServeInvocation) -> (LocalPdsStorage, String, String) {
    match &invocation.storage {
        invocation::Storage::Memory => (
            LocalPdsStorage::Memory,
            "memory storage".into(),
            "state is discarded when this process exits".into(),
        ),
        invocation::Storage::File(path) => (
            LocalPdsStorage::File(path.clone()),
            format!("file storage at {}", path.display()),
            "state persists across restarts".into(),
        ),
    }
}

#[derive(Debug)]
pub enum ProbeObservation {
    HttpStatus(u16),
    CommunicationFailure(RuntimeFailure),
}

impl std::fmt::Display for ProbeObservation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HttpStatus(status) => write!(formatter, "HTTP {status}"),
            Self::CommunicationFailure(error) => {
                write!(formatter, "communication failure: {error}")
            }
        }
    }
}

fn parse_http_status(response: &[u8]) -> Result<u16, RuntimeFailure> {
    let line = response
        .split(|byte| *byte == b'\n')
        .next()
        .ok_or(RuntimeFailure::Http(HttpFailure::MissingStatusLine))?;
    let line = std::str::from_utf8(line)
        .map_err(|source| RuntimeFailure::Http(HttpFailure::InvalidStatusLineUtf8 { source }))?
        .trim_end_matches('\r');
    let status = line.split_whitespace().nth(1).ok_or_else(|| {
        RuntimeFailure::Http(HttpFailure::InvalidStatusLine {
            line: line.to_owned(),
        })
    })?;
    status.parse::<u16>().map_err(|source| {
        RuntimeFailure::Http(HttpFailure::InvalidStatusCode {
            status: status.to_owned(),
            source,
        })
    })
}

fn probe_describe_server(endpoint: &str) -> ProbeObservation {
    let result = (|| -> Result<u16, RuntimeFailure> {
        let authority =
            endpoint
                .strip_prefix("http://")
                .ok_or_else(|| RuntimeFailure::Endpoint {
                    endpoint: endpoint.to_owned(),
                })?;
        let address = authority.parse().map_err(|source| {
            RuntimeFailure::Http(HttpFailure::InvalidAddress {
                authority: authority.to_owned(),
                source,
            })
        })?;
        let mut stream =
            TcpStream::connect_timeout(&address, Duration::from_millis(200)).map_err(|source| {
                RuntimeFailure::Http(HttpFailure::Connect {
                    authority: authority.to_owned(),
                    source,
                })
            })?;
        stream
            .set_read_timeout(Some(Duration::from_millis(200)))
            .map_err(|source| {
                RuntimeFailure::Http(HttpFailure::Configure {
                    authority: authority.to_owned(),
                    source,
                })
            })?;
        let request = format!(
            "GET /xrpc/com.atproto.server.describeServer HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).map_err(|source| {
            RuntimeFailure::Http(HttpFailure::Write {
                authority: authority.to_owned(),
                source,
            })
        })?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).map_err(|source| {
            RuntimeFailure::Http(HttpFailure::Read {
                authority: authority.to_owned(),
                source,
            })
        })?;
        parse_http_status(&response)
    })();
    match result {
        Ok(status) => ProbeObservation::HttpStatus(status),
        Err(error) => ProbeObservation::CommunicationFailure(error),
    }
}

fn startup_probe(endpoint: &str) -> ProbeObservation {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let observation = probe_describe_server(endpoint);
        if matches!(observation, ProbeObservation::HttpStatus(200..=299))
            || Instant::now() >= deadline
        {
            return observation;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn start(invocation: &invocation::ServeInvocation) -> Result<ManagedRuntime, RuntimeFailure> {
    let (storage, location, persistence) = storage(invocation);
    let runtime = LocalPdsRuntime::start(
        LocalPdsLaunch {
            bind: ([127, 0, 0, 1], invocation.port).into(),
            storage,
        },
        neco_atproto_pds::stderr_connection_failure_sink(),
    )
    .map_err(|error| RuntimeFailure::Serve(ServeFailure::Runtime(error)))?;
    let observation = startup_probe(runtime.endpoint());
    if !matches!(observation, ProbeObservation::HttpStatus(200..=299)) {
        let endpoint = runtime.endpoint().to_owned();
        let cleanup = runtime
            .stop_handle()
            .request_stop()
            .and_then(|()| runtime.join());
        return Err(RuntimeFailure::Serve(match cleanup {
            Ok(()) => ServeFailure::ReadinessFailed {
                endpoint,
                observation: Box::new(observation),
            },
            Err(cleanup) => ServeFailure::ReadinessCleanupFailed {
                endpoint,
                observation: Box::new(observation),
                cleanup,
            },
        }));
    }
    Ok(ManagedRuntime {
        runtime,
        location,
        persistence,
    })
}

struct ManagedRuntime {
    runtime: RunningLocalPds,
    location: String,
    persistence: String,
}

enum StopOutcome {
    AlreadyStopped,
    StoppedNormally,
}

impl StopOutcome {
    fn as_str(&self) -> &'static str {
        match self {
            Self::AlreadyStopped => "already stopped",
            Self::StoppedNormally => "stopped normally",
        }
    }
}

enum RuntimeState {
    Stopped,
    Running(ManagedRuntime),
}

impl RuntimeState {
    fn status(&self, verbose: bool) -> String {
        match self {
            Self::Stopped => "stopped".into(),
            Self::Running(value) => value.status(verbose),
        }
    }
    fn stop(&mut self) -> Result<StopOutcome, RuntimeFailure> {
        let previous = std::mem::replace(self, Self::Stopped);
        match previous {
            Self::Stopped => Ok(StopOutcome::AlreadyStopped),
            Self::Running(value) => value.stop().map(|()| StopOutcome::StoppedNormally),
        }
    }
}

impl ManagedRuntime {
    fn endpoint(&self) -> &str {
        self.runtime.endpoint()
    }

    fn observation(&self) -> String {
        let listener_thread_is_alive = self.runtime.listener_thread_is_alive();
        let listener_thread = if listener_thread_is_alive {
            "alive"
        } else {
            "finished"
        };
        let divergence = if listener_thread_is_alive {
            ""
        } else {
            "; declared Running differs from observation: listener thread has ended"
        };
        format!(
            "probe {}; listener thread {listener_thread}{divergence}",
            probe_describe_server(self.endpoint())
        )
    }

    fn status(&self, verbose: bool) -> String {
        if verbose {
            format!(
                "running; declared URL {}; storage {}; persistence {}; {}",
                self.endpoint(),
                self.location,
                self.persistence,
                self.observation()
            )
        } else {
            format!("running on {} ({})", self.endpoint(), self.location)
        }
    }

    fn stop(self) -> Result<(), RuntimeFailure> {
        self.runtime
            .stop_handle()
            .request_stop()
            .map_err(|error| RuntimeFailure::Serve(ServeFailure::Runtime(error)))?;
        self.runtime
            .join()
            .map_err(|error| RuntimeFailure::Serve(ServeFailure::Runtime(error)))?;
        Ok(())
    }
}

fn serve_foreground(invocation: invocation::ServeInvocation) -> Result<String, RuntimeFailure> {
    let verbose = invocation.verbose;
    let mut startup_failure = None;
    let result = interruptible(|interrupted| {
        let managed = match start(&invocation) {
            Ok(managed) => managed,
            Err(error) => {
                startup_failure = Some(error);
                return Ok(());
            }
        };
        let announcement = if verbose {
            format!(
                "listening on {}; storage {}; persistence {}; probe HTTP success; Ctrl-C stops the server",
                managed.endpoint(),
                managed.location,
                managed.persistence
            )
        } else {
            format!(
                "listening on {} ({}; Ctrl-C stops the server)",
                managed.endpoint(),
                managed.location
            )
        };
        emit_error(&lifecycle("serve", &announcement))?;
        while !interrupted.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        managed.stop()
    })
    .map_err(RuntimeFailure::Input)?;
    if let Some(error) = startup_failure {
        return Err(error);
    }
    match result {
        ProcessResult::Completed(()) | ProcessResult::Interrupted => {
            emit_error(&lifecycle("serve", "stopped normally"))?;
            Ok(String::new())
        }
        ProcessResult::Failed(error) => Err(error),
    }
}

fn repl() -> Result<String, RuntimeFailure> {
    let mut runtime = RuntimeState::Stopped;
    run_repl_with("neco-atproto-pds-cli> ", |event, context| match event {
        InputEvent::Interrupted => {
            emit_error(&lifecycle("input", "cancelled by Ctrl-C"))?;
            Ok(ReplDecision::Continue)
        }
        InputEvent::EndOfInput => {
            let stopped = runtime.stop()?;
            if !matches!(stopped, StopOutcome::AlreadyStopped) {
                emit_error(&lifecycle("exit", stopped.as_str()))?;
            }
            Ok(ReplDecision::Exit)
        }
        InputEvent::Value(line) => {
            let words = match split_shell_words(&line) {
                Ok(words) => words,
                Err(error) => {
                    emit_error(&format!("usage: {error}"))?;
                    return Ok(ReplDecision::Continue);
                }
            };
            let (command, arguments) = match repl_command(&words) {
                Ok(parsed) => parsed,
                Err(error) => {
                    emit_error(&format!("usage: {error}"))?;
                    return Ok(ReplDecision::Continue);
                }
            };
            match command {
                ReplCommand::Exit => {
                    let stopped = runtime.stop()?;
                    if !matches!(stopped, StopOutcome::AlreadyStopped) {
                        emit_error(&lifecycle("exit", stopped.as_str()))?;
                    }
                    Ok(ReplDecision::Exit)
                }
                ReplCommand::Status => {
                    match parse_status_verbose(arguments) {
                        Ok(verbose) => emit_error(&lifecycle("status", &runtime.status(verbose)))?,
                        Err(error) => emit_error(&format!("usage: {error}"))?,
                    }
                    Ok(ReplDecision::Continue)
                }
                ReplCommand::Stop => {
                    let stopped = runtime.stop()?;
                    emit_error(&lifecycle("stop", stopped.as_str()))?;
                    Ok(ReplDecision::Continue)
                }
                ReplCommand::Version => {
                    emit_output(&version_text())?;
                    Ok(ReplDecision::Continue)
                }
                ReplCommand::Serve => {
                    if matches!(runtime, RuntimeState::Running(_)) {
                        emit_error("serve: PDS is already running")?;
                    } else {
                        match invocation::parse_serve_arguments(arguments) {
                            Ok(invocation::ServeParsed::Serve(value)) => {
                                let verbose = value.verbose;
                                match start(&value) {
                                    Ok(value) => {
                                        emit_error(&lifecycle("serve", &value.status(verbose)))?;
                                        runtime = RuntimeState::Running(value);
                                    }
                                    Err(error) => emit_error(&format!("serve: {error}"))?,
                                }
                            }
                            Ok(invocation::ServeParsed::Help) => {
                                emit_output(&command_table::repl_help_text())?;
                            }
                            Err(error) => emit_error(&format!("serve: {error}"))?,
                        }
                    }
                    Ok(ReplDecision::Continue)
                }
                ReplCommand::CreateAccount => {
                    match invocation::parse_create_account_arguments(arguments) {
                        Ok(invocation::CreateAccountParsed::CreateAccount(mut value)) => {
                            let managed_runtime = match &runtime {
                                RuntimeState::Running(running) if !value.host_supplied => {
                                    Some(running)
                                }
                                RuntimeState::Running(_) | RuntimeState::Stopped => None,
                            };
                            if let Some(running) = managed_runtime {
                                value.host = running.endpoint().to_owned();
                            }
                            match create_account(value, context) {
                                Ok(value) => emit_output(&value)?,
                                Err(error) => emit_error(&format!("create-account: {error}"))?,
                            }
                        }
                        Ok(invocation::CreateAccountParsed::Help) => {
                            emit_output(&command_table::repl_help_text())?;
                        }
                        Err(error) => emit_error(&format!("create-account: {error}"))?,
                    }
                    Ok(ReplDecision::Continue)
                }
                ReplCommand::Help => {
                    emit_output(&command_table::repl_help_text())?;
                    Ok(ReplDecision::Continue)
                }
            }
        }
    })
    .map_err(|failure| match failure {
        ReplFailure::Input(error) => RuntimeFailure::Input(error),
        ReplFailure::Output(source) => RuntimeFailure::Output { source },
        ReplFailure::Command(error) => error,
    })?;
    Ok(String::new())
}

fn parse_status_verbose(arguments: &[String]) -> Result<bool, UsageFailure> {
    match arguments {
        [] => Ok(false),
        [flag] if matches!(flag.as_str(), "--verbose" | "-v") => Ok(true),
        _ => Err(UsageFailure::StatusArguments),
    }
}

fn repl_command(words: &[String]) -> Result<(ReplCommand, &[String]), UsageFailure> {
    let Some((name, arguments)) = words.split_first() else {
        return Err(UsageFailure::MissingCommand);
    };
    let command = command_table::find_repl(name.as_str()).ok_or_else(|| {
        UsageFailure::UnknownReplCommand {
            command: name.clone(),
        }
    })?;
    if matches!(
        command,
        ReplCommand::Stop | ReplCommand::Help | ReplCommand::Version | ReplCommand::Exit
    ) && !arguments.is_empty()
    {
        return Err(UsageFailure::UnexpectedArguments {
            command: name.clone(),
        });
    }
    Ok((command, arguments))
}

fn password_input_failure(error: InputFailure) -> RuntimeFailure {
    RuntimeFailure::Input(error)
}

fn create_account_direct(
    invocation: invocation::CreateAccountInvocation,
) -> Result<String, RuntimeFailure> {
    let password = read_hidden_secret("Password (input hidden; Enter submits; Ctrl-C cancels): ")
        .map_err(password_input_failure)?;
    create_account_with_password(invocation, password)
}

fn create_account(
    invocation: invocation::CreateAccountInvocation,
    context: &mut ReplContext,
) -> Result<String, RuntimeFailure> {
    let password = context
        .read_hidden_secret("Password (input hidden; Enter submits; Ctrl-C cancels): ")
        .map_err(password_input_failure)?;
    create_account_with_password(invocation, password)
}

fn create_account_with_password(
    invocation: invocation::CreateAccountInvocation,
    password: InputEvent,
) -> Result<String, RuntimeFailure> {
    let password = match password {
        InputEvent::Value(value) if !value.is_empty() => value,
        InputEvent::Value(_) => return Err(RuntimeFailure::Usage(UsageFailure::EmptyPassword)),
        InputEvent::Interrupted => {
            return Err(RuntimeFailure::Usage(
                UsageFailure::AccountCreationCancelled,
            ))
        }
        InputEvent::EndOfInput => {
            return Err(RuntimeFailure::Usage(UsageFailure::PasswordInputEnded))
        }
    };
    let host = invocation.host;
    let sdk_failure = |source: SdkFailure| RuntimeFailure::Sdk {
        host: host.clone(),
        source,
    };
    let client = Client::new().map_err(&sdk_failure)?;
    let route = RouteSelection::new(&host, RouteRole::PdsAccount).map_err(|source| {
        RuntimeFailure::Route {
            host: host.clone(),
            source,
        }
    })?;
    let mut transport =
        HttpHostAdapter::new(&host, "neco-atproto-pds-cli@1", xrpc_http_configuration());
    let mut execution = ExecutionContext::anonymous(route, &mut transport).map_err(&sdk_failure)?;
    let account = sdk::create_account(
        &client,
        &mut execution,
        lexicon::com_atproto_server_createAccount__defs_main_input_schema {
            did: None,
            email: None,
            handle: invocation.handle,
            inviteCode: None,
            password: Some(password),
            plcOp: None,
            recoveryKey: None,
            verificationCode: None,
            verificationPhone: None,
            extras: Vec::new(),
        },
    )
    .map_err(&sdk_failure)?
    .output;
    serde_json::to_string(&serde_json::json!({"did": account.did, "handle": account.handle}))
        .map_err(|source| RuntimeFailure::Output {
            source: io::Error::other(source),
        })
}

#[cfg(test)]
mod tests {
    use super::{
        parse_http_status, password_input_failure, probe_describe_server, HttpFailure,
        InputFailure, ProbeObservation, RuntimeFailure,
    };

    #[test]
    fn parses_http_status_from_describe_server_response() {
        assert!(matches!(
            parse_http_status(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            Ok(200)
        ));
        assert!(matches!(
            parse_http_status(b"not HTTP\r\n"),
            Err(RuntimeFailure::Http(HttpFailure::InvalidStatusCode { .. }))
        ));
    }

    #[test]
    fn probe_reports_communication_failures() {
        assert!(matches!(
            probe_describe_server("https://127.0.0.1:2583"),
            ProbeObservation::CommunicationFailure(_)
        ));
    }

    #[test]
    fn runtime_probe_failure_keeps_io_source() {
        let observation = probe_describe_server("http://127.0.0.1:1");
        let ProbeObservation::CommunicationFailure(failure) = observation else {
            panic!("expected CommunicationFailure");
        };
        assert!(matches!(
            failure,
            RuntimeFailure::Http(HttpFailure::Connect { .. })
        ));
        let mut current = std::error::Error::source(&failure);
        let mut io_source = None;
        while let Some(err) = current {
            if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
                io_source = Some(io_err);
                break;
            }
            current = err.source();
        }
        assert!(io_source.is_some());
    }

    #[test]
    fn runtime_input_failure_keeps_input_source() {
        let failure = password_input_failure(InputFailure::TerminalMode);
        assert!(matches!(failure, RuntimeFailure::Input(_)));
        assert_eq!(
            failure.to_string(),
            "password requires an interactive terminal"
        );
        let source =
            std::error::Error::source(&failure).and_then(|err| err.downcast_ref::<InputFailure>());
        assert!(matches!(source, Some(InputFailure::TerminalMode)));
    }

    #[test]
    fn runtime_endpoint_failure_names_condition() {
        let observation = probe_describe_server("https://example.com");
        let ProbeObservation::CommunicationFailure(failure) = observation else {
            panic!("expected CommunicationFailure");
        };
        assert!(matches!(failure, RuntimeFailure::Endpoint { .. }));
        assert_eq!(
            failure.to_string(),
            "unsupported endpoint scheme: https://example.com"
        );
        assert!(std::error::Error::source(&failure).is_none());
    }
}
