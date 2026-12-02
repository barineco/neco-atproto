#![allow(clippy::result_large_err, clippy::large_enum_variant)]

pub mod command_table;
pub mod completions;
pub mod invocation;
pub mod output;

use std::{
    io::{self, Read, Write},
    net::TcpStream,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use crate::command_table::Command;
use neco_atproto::{
    lexicon, permission::ExactJson, sdk, xrpc_http_configuration, Client, ExecutionContext,
    RouteRole, RouteSelection, SdkFailure,
};
use neco_atproto_cli_interaction::{
    interruptible, lifecycle, read_hidden_secret, run_repl, split_shell_words, stdin_is_terminal,
    InputEvent, InputFailure, ProcessResult, ReplContext, ReplDecision,
};
use neco_atproto_pds::{LocalPdsLaunch, LocalPdsRuntime, LocalPdsStorage, RunningLocalPds};
use neco_atproto_xrpc::HttpHostAdapter;

#[derive(Debug)]
pub enum CliFailure {
    Usage(String),
    Runtime(RuntimeFailure),
}

#[derive(Debug)]
pub struct RuntimeFailure {
    message: String,
    sdk: Option<SdkFailure>,
}

impl RuntimeFailure {
    pub fn sdk_failure(&self) -> Option<&SdkFailure> {
        self.sdk.as_ref()
    }
}

impl From<String> for RuntimeFailure {
    fn from(message: String) -> Self {
        Self { message, sdk: None }
    }
}

impl From<&str> for RuntimeFailure {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

impl std::fmt::Display for RuntimeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for RuntimeFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.sdk.as_ref().map(|error| error as _)
    }
}

impl CliFailure {
    pub fn message(&self) -> &str {
        match self {
            Self::Usage(message) => message,
            Self::Runtime(error) => &error.message,
        }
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
        invocation::Invocation::Repl => repl().map_err(|error| CliFailure::Runtime(error.into())),
        invocation::Invocation::Help => Ok(command_table::help_text()),
        invocation::Invocation::Version => Ok(version_text()),
        invocation::Invocation::CompletionsFish => Ok(completions::fish()),
        invocation::Invocation::Serve(value) => {
            serve_foreground(value).map_err(|error| CliFailure::Runtime(error.into()))
        }
        invocation::Invocation::CreateAccount(value) => {
            create_account_direct(value).map_err(CliFailure::Runtime)
        }
    }
}

fn emit_error(value: &str) -> Result<(), String> {
    let mut errors = io::stderr().lock();
    writeln!(errors, "{value}").map_err(|_| "interactive output cannot be written".into())
}

fn emit_output(value: &str) -> Result<(), String> {
    let mut output = io::stdout().lock();
    writeln!(output, "{value}").map_err(|_| "interactive output cannot be written".into())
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

#[derive(Debug, PartialEq, Eq)]
enum ProbeObservation {
    HttpStatus(u16),
    CommunicationFailure(String),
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

fn parse_http_status(response: &[u8]) -> Result<u16, String> {
    let line = response
        .split(|byte| *byte == b'\n')
        .next()
        .ok_or_else(|| "response did not contain an HTTP status line".to_owned())?;
    let line = std::str::from_utf8(line)
        .map_err(|_| "response status line was not UTF-8".to_owned())?
        .trim_end_matches('\r');
    let status = line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("invalid HTTP status line: {line}"))?;
    status
        .parse::<u16>()
        .map_err(|_| format!("invalid HTTP status: {status}"))
}

fn probe_describe_server(endpoint: &str) -> ProbeObservation {
    let result = (|| -> Result<u16, String> {
        let authority = endpoint
            .strip_prefix("http://")
            .ok_or_else(|| format!("unsupported endpoint scheme: {endpoint}"))?;
        let address = authority
            .parse()
            .map_err(|error| format!("invalid endpoint address {authority}: {error}"))?;
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_millis(200))
            .map_err(|error| format!("connect {authority}: {error}"))?;
        stream
            .set_read_timeout(Some(Duration::from_millis(200)))
            .map_err(|error| format!("configure {authority}: {error}"))?;
        let request = format!(
            "GET /xrpc/com.atproto.server.describeServer HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|error| format!("write {authority}: {error}"))?;
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .map_err(|error| format!("read {authority}: {error}"))?;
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

fn start(invocation: &invocation::ServeInvocation) -> Result<ManagedRuntime, String> {
    let (storage, location, persistence) = storage(invocation);
    let runtime = LocalPdsRuntime::start(LocalPdsLaunch {
        bind: ([127, 0, 0, 1], invocation.port).into(),
        storage,
    })
    .map_err(|error| error.to_string())?;
    let observation = startup_probe(runtime.endpoint());
    if !matches!(observation, ProbeObservation::HttpStatus(200..=299)) {
        let endpoint = runtime.endpoint().to_owned();
        let cleanup = runtime
            .stop_handle()
            .request_stop()
            .and_then(|()| runtime.join())
            .map_err(|error| error.to_string());
        return match cleanup {
            Ok(()) => Err(format!(
                "readiness probe for {endpoint} failed: {observation}"
            )),
            Err(error) => Err(format!(
                "readiness probe for {endpoint} failed: {observation}; cleanup failed: {error}"
            )),
        };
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
    fn stop(&mut self) -> Result<String, String> {
        let previous = std::mem::replace(self, Self::Stopped);
        match previous {
            Self::Stopped => Ok("already stopped".into()),
            Self::Running(value) => value.stop(),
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

    fn stop(self) -> Result<String, String> {
        self.runtime
            .stop_handle()
            .request_stop()
            .map_err(|error| error.to_string())?;
        self.runtime.join().map_err(|error| error.to_string())?;
        Ok("stopped normally".into())
    }
}

fn serve_foreground(invocation: invocation::ServeInvocation) -> Result<String, String> {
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
        let runtime = managed.runtime;
        runtime
            .stop_handle()
            .request_stop()
            .map_err(|error| error.to_string())?;
        runtime.join().map_err(|error| error.to_string())
    })?;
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

fn repl() -> Result<String, String> {
    let mut runtime = RuntimeState::Stopped;
    run_repl("neco-atproto-pds-cli> ", |event, context| match event {
        InputEvent::Interrupted => {
            emit_error(&lifecycle("input", "cancelled by Ctrl-C"))?;
            Ok(ReplDecision::Continue)
        }
        InputEvent::EndOfInput => {
            let stopped = runtime.stop()?;
            if stopped != "already stopped" {
                emit_error(&lifecycle("exit", &stopped))?;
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
            let command = match repl_command(&words) {
                Ok(command) => command,
                Err(error) => {
                    emit_error(&format!("usage: {error}"))?;
                    return Ok(ReplDecision::Continue);
                }
            };
            match command {
                Command::Exit => {
                    let stopped = runtime.stop()?;
                    if stopped != "already stopped" {
                        emit_error(&lifecycle("exit", &stopped))?;
                    }
                    Ok(ReplDecision::Exit)
                }
                Command::Status => {
                    match parse_status_verbose(&words[1..]) {
                        Ok(verbose) => emit_error(&lifecycle("status", &runtime.status(verbose)))?,
                        Err(error) => emit_error(&format!("usage: {error}"))?,
                    }
                    Ok(ReplDecision::Continue)
                }
                Command::Stop => {
                    let stopped = runtime.stop()?;
                    emit_error(&lifecycle("stop", &stopped))?;
                    Ok(ReplDecision::Continue)
                }
                Command::Version => {
                    emit_output(&version_text())?;
                    Ok(ReplDecision::Continue)
                }
                Command::Serve => {
                    if matches!(runtime, RuntimeState::Running(_)) {
                        emit_error("serve: PDS is already running")?;
                    } else {
                        match invocation::parse(&words) {
                            Ok(invocation::Invocation::Serve(value)) => {
                                let verbose = value.verbose;
                                match start(&value) {
                                    Ok(value) => {
                                        emit_error(&lifecycle("serve", &value.status(verbose)))?;
                                        runtime = RuntimeState::Running(value);
                                    }
                                    Err(error) => emit_error(&format!("serve: {error}"))?,
                                }
                            }
                            Ok(invocation::Invocation::Help) => {
                                emit_output(&command_table::repl_help_text())?;
                            }
                            Ok(_) => unreachable!(),
                            Err(error) => emit_error(&format!("serve: {error}"))?,
                        }
                    }
                    Ok(ReplDecision::Continue)
                }
                Command::CreateAccount => {
                    match invocation::parse(&words) {
                        Ok(invocation::Invocation::CreateAccount(mut value)) => {
                            let managed_runtime = (!value.host_supplied)
                                .then_some(match &runtime {
                                    RuntimeState::Running(running) => Some(running),
                                    RuntimeState::Stopped => None,
                                })
                                .flatten();
                            if let Some(running) = managed_runtime {
                                value.host = running.endpoint().to_owned();
                            }
                            match create_account(value, context) {
                                Ok(value) => emit_output(&value)?,
                                Err(error) => emit_error(&format!("create-account: {error}"))?,
                            }
                        }
                        Ok(invocation::Invocation::Help) => {
                            emit_output(&command_table::repl_help_text())?;
                        }
                        Ok(_) => unreachable!(),
                        Err(error) => emit_error(&format!("create-account: {error}"))?,
                    }
                    Ok(ReplDecision::Continue)
                }
                Command::Help => {
                    emit_output(&command_table::repl_help_text())?;
                    Ok(ReplDecision::Continue)
                }
                Command::Completions | Command::Repl => {
                    unreachable!("non-REPL commands are excluded above")
                }
            }
        }
    })?;
    Ok(String::new())
}

fn parse_status_verbose(arguments: &[String]) -> Result<bool, String> {
    match arguments {
        [] => Ok(false),
        [flag] if matches!(flag.as_str(), "--verbose" | "-v") => Ok(true),
        _ => Err("status accepts only optional --verbose (-v)".into()),
    }
}

fn repl_command(words: &[String]) -> Result<Command, String> {
    let Some(name) = words.first().map(String::as_str) else {
        return Err("command is required".into());
    };
    let declaration = command_table::find(name)
        .filter(|item| item.repl)
        .ok_or_else(|| format!("unknown command: {name}; run help"))?;
    if matches!(
        declaration.command,
        Command::Stop | Command::Help | Command::Version | Command::Exit
    ) && words.len() != 1
    {
        return Err(format!("{name} accepts no arguments"));
    }
    Ok(declaration.command)
}

fn password_input_failure(error: InputFailure) -> String {
    match error {
        InputFailure::TerminalMode => "password requires an interactive terminal".into(),
        error => error.to_string(),
    }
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
        InputEvent::Value(_) => return Err("password is empty".into()),
        InputEvent::Interrupted => return Err("account creation cancelled by Ctrl-C".into()),
        InputEvent::EndOfInput => return Err("password input ended".into()),
    };
    let host = invocation.host;
    let sdk_failure = |error: SdkFailure| RuntimeFailure {
        message: output::operation_failure(&host, &error),
        sdk: Some(error),
    };
    let client = Client::new().map_err(&sdk_failure)?;
    let route = RouteSelection::new(&host, RouteRole::PdsAccount)
        .map_err(|error| RuntimeFailure::from(format!("invalid PDS host {host}: {error}")))?;
    let mut transport =
        HttpHostAdapter::new(&host, "neco-atproto-pds-cli@1", xrpc_http_configuration());
    let mut execution = ExecutionContext::anonymous(route, &mut transport).map_err(&sdk_failure)?;
    let account = sdk::create_account(
        &client,
        &mut execution,
        lexicon::com_atproto_server_createAccount__defs_main_input_schema {
            did: None,
            email: None,
            handle: Some(ExactJson::Str(invocation.handle)),
            inviteCode: None,
            password: Some(ExactJson::Str(password)),
            plcOp: None,
            recoveryKey: None,
            verificationCode: None,
            verificationPhone: None,
            extras: Vec::new(),
        },
    )
    .map_err(sdk_failure)?
    .output;
    let Some(ExactJson::Str(ref did)) = account.did else {
        return Err("account output did is missing".into());
    };
    let Some(ExactJson::Str(ref handle)) = account.handle else {
        return Err("account output handle is missing".into());
    };
    serde_json::to_string(&serde_json::json!({"did": did, "handle": handle}))
        .map_err(|_| "account output cannot be rendered".into())
}

#[cfg(test)]
mod tests {
    use super::{parse_http_status, probe_describe_server, ProbeObservation};

    #[test]
    fn parses_http_status_from_describe_server_response() {
        assert_eq!(
            parse_http_status(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            Ok(200)
        );
        assert_eq!(
            parse_http_status(b"not HTTP\r\n"),
            Err("invalid HTTP status: HTTP".into())
        );
    }

    #[test]
    fn probe_reports_communication_failures() {
        assert!(matches!(
            probe_describe_server("https://127.0.0.1:2583"),
            ProbeObservation::CommunicationFailure(_)
        ));
    }
}
