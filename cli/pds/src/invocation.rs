use std::{fmt, num::ParseIntError, path::PathBuf};

use neco_atproto_pds::local_runtime::canonical_endpoint;

use crate::command_table::{self, DirectCommand};

#[derive(Debug)]
pub enum Invocation {
    Repl,
    Serve(ServeInvocation),
    CreateAccount(CreateAccountInvocation),
    CompletionsFish,
    Version,
    Help,
}

#[derive(Debug)]
pub struct ServeInvocation {
    pub port: u16,
    pub storage: Storage,
    pub verbose: bool,
}

#[derive(Debug)]
pub enum Storage {
    Memory,
    File(PathBuf),
}

#[derive(Debug)]
pub struct CreateAccountInvocation {
    pub handle: String,
    pub host: String,
    pub host_supplied: bool,
}

#[derive(Debug)]
pub enum InvocationFailure {
    InvalidPort {
        value: String,
        source: ParseIntError,
    },
    MissingArgument {
        argument: &'static str,
    },
    UnknownCommand {
        command: String,
    },
    UnknownFlag {
        command: &'static str,
        flag: String,
    },
    InvalidStorage,
    MissingRequiredArgument {
        detail: &'static str,
    },
    UnexpectedArgument {
        command: &'static str,
    },
    UnsupportedInNonInteractive {
        command: String,
    },
}

impl fmt::Display for InvocationFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPort { value, source } => {
                write!(formatter, "--port requires u16 ({value}): {source}")
            }
            Self::MissingArgument { argument } => match *argument {
                "--port" => formatter.write_str("--port requires N"),
                "--data-dir" => formatter.write_str("--data-dir requires PATH"),
                "--handle" => formatter.write_str("--handle requires H"),
                "--host" => formatter.write_str("--host requires URL"),
                other => write!(formatter, "{other} requires an argument"),
            },
            Self::UnknownCommand { command } => write!(formatter, "unknown command: {command}"),
            Self::UnknownFlag { command, flag } => {
                write!(formatter, "unknown {command} option: {flag}")
            }
            Self::InvalidStorage => formatter.write_str("--memory cannot use --data-dir"),
            Self::MissingRequiredArgument { detail } => formatter.write_str(detail),
            Self::UnexpectedArgument { command } => {
                write!(formatter, "{command} accepts no arguments")
            }
            Self::UnsupportedInNonInteractive { command } => {
                write!(
                    formatter,
                    "{command} is unsupported in non-interactive mode"
                )
            }
        }
    }
}

impl std::error::Error for InvocationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPort { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub(crate) enum ServeParsed {
    Serve(ServeInvocation),
    Help,
}

pub(crate) enum CreateAccountParsed {
    CreateAccount(CreateAccountInvocation),
    Help,
}

pub fn parse(arguments: &[String]) -> Result<Invocation, InvocationFailure> {
    parse_with_terminal(arguments, false)
}

pub fn parse_with_terminal(
    arguments: &[String],
    interactive: bool,
) -> Result<Invocation, InvocationFailure> {
    let Some((command, rest)) = arguments.split_first() else {
        return Ok(if interactive {
            Invocation::Repl
        } else {
            Invocation::Help
        });
    };
    let declaration = command_table::find_direct(command.as_str()).ok_or_else(|| {
        InvocationFailure::UnknownCommand {
            command: command.clone(),
        }
    })?;
    match declaration {
        DirectCommand::Serve => parse_serve(rest),
        DirectCommand::CreateAccount => parse_create_account(rest),
        DirectCommand::Repl => match rest {
            [] => Ok(Invocation::Repl),
            [flag] if matches!(flag.as_str(), "--help" | "-h") => Ok(Invocation::Help),
            _ => Err(InvocationFailure::UnexpectedArgument { command: "repl" }),
        },
        DirectCommand::Completions => match rest {
            [value] if value == "fish" => Ok(Invocation::CompletionsFish),
            [flag] if matches!(flag.as_str(), "--help" | "-h") => Ok(Invocation::Help),
            _ => Err(InvocationFailure::MissingRequiredArgument {
                detail: "completions requires fish",
            }),
        },
        DirectCommand::Version => {
            if rest.is_empty() {
                Ok(Invocation::Version)
            } else {
                Err(InvocationFailure::UnexpectedArgument { command: "version" })
            }
        }
        DirectCommand::Help => {
            if rest.is_empty() {
                Ok(Invocation::Help)
            } else {
                Err(InvocationFailure::UnexpectedArgument { command: "help" })
            }
        }
    }
}

pub(crate) fn parse_serve_arguments(
    arguments: &[String],
) -> Result<ServeParsed, InvocationFailure> {
    let mut port = 2583;
    let mut data_dir = None;
    let mut memory = false;
    let mut verbose = false;
    let mut iterator = arguments.iter();
    while let Some(argument) = iterator.next() {
        match argument.as_str() {
            "--port" => {
                let value = iterator
                    .next()
                    .ok_or(InvocationFailure::MissingArgument { argument: "--port" })?;
                port = value
                    .parse()
                    .map_err(|source| InvocationFailure::InvalidPort {
                        value: value.clone(),
                        source,
                    })?;
            }
            "--data-dir" => {
                let value = iterator.next().ok_or(InvocationFailure::MissingArgument {
                    argument: "--data-dir",
                })?;
                data_dir = Some(PathBuf::from(value));
            }
            "--memory" => memory = true,
            "--verbose" | "-v" => verbose = true,
            "--help" | "-h" => return Ok(ServeParsed::Help),
            option => {
                return Err(InvocationFailure::UnknownFlag {
                    command: "serve",
                    flag: option.to_owned(),
                })
            }
        }
    }
    if memory && data_dir.is_some() {
        return Err(InvocationFailure::InvalidStorage);
    }
    let storage = if memory {
        Storage::Memory
    } else {
        let path = match data_dir {
            Some(path) => path,
            None => default_state_path(),
        };
        Storage::File(path)
    };
    Ok(ServeParsed::Serve(ServeInvocation {
        port,
        storage,
        verbose,
    }))
}

fn parse_serve(arguments: &[String]) -> Result<Invocation, InvocationFailure> {
    match parse_serve_arguments(arguments)? {
        ServeParsed::Serve(value) => Ok(Invocation::Serve(value)),
        ServeParsed::Help => Ok(Invocation::Help),
    }
}

pub(crate) fn parse_create_account_arguments(
    arguments: &[String],
) -> Result<CreateAccountParsed, InvocationFailure> {
    let mut handle = None;
    let mut host = canonical_endpoint(([127, 0, 0, 1], 2583).into());
    let mut host_supplied = false;
    let mut iterator = arguments.iter();
    while let Some(argument) = iterator.next() {
        match argument.as_str() {
            "--handle" => {
                let value = iterator.next().ok_or(InvocationFailure::MissingArgument {
                    argument: "--handle",
                })?;
                handle = Some(value.clone());
            }
            "--host" => {
                let value = iterator
                    .next()
                    .ok_or(InvocationFailure::MissingArgument { argument: "--host" })?;
                host = value.clone();
                host_supplied = true;
            }
            "--help" | "-h" => return Ok(CreateAccountParsed::Help),
            option => {
                return Err(InvocationFailure::UnknownFlag {
                    command: "create-account",
                    flag: option.to_owned(),
                })
            }
        }
    }
    let handle = handle.ok_or(InvocationFailure::MissingRequiredArgument {
        detail: "create-account requires --handle H",
    })?;
    if !handle.contains('.') {
        return Err(InvocationFailure::MissingRequiredArgument {
            detail: "create-account handle requires a TLD suffix; a locally started PDS for development has no delegated domain, so use <name>.test (e.g. alice.test)",
        });
    }
    Ok(CreateAccountParsed::CreateAccount(
        CreateAccountInvocation {
            handle,
            host,
            host_supplied,
        },
    ))
}

fn parse_create_account(arguments: &[String]) -> Result<Invocation, InvocationFailure> {
    match parse_create_account_arguments(arguments)? {
        CreateAccountParsed::CreateAccount(value) => Ok(Invocation::CreateAccount(value)),
        CreateAccountParsed::Help => Ok(Invocation::Help),
    }
}

pub fn default_state_path() -> PathBuf {
    if let Some(path) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(path).join("necosystems/neco-atproto/pds");
    }
    match std::env::var_os("HOME") {
        Some(path) => PathBuf::from(path).join(".local/state/necosystems/neco-atproto/pds"),
        None => PathBuf::from(".local/state/necosystems/neco-atproto/pds"),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        default_state_path, parse, parse_with_terminal, Invocation, InvocationFailure, Storage,
    };
    use neco_atproto_pds::local_runtime::canonical_endpoint;
    use std::path::PathBuf;

    #[test]
    fn parses_the_public_command_surface() {
        assert!(matches!(parse(&[]), Ok(Invocation::Help)));
        assert!(matches!(
            parse_with_terminal(&[], true),
            Ok(Invocation::Repl)
        ));
        assert!(matches!(parse(&["repl".into()]), Ok(Invocation::Repl)));
        assert!(matches!(parse(&["help".into()]), Ok(Invocation::Help)));
        assert!(matches!(parse(&["--help".into()]), Ok(Invocation::Help)));
        assert!(matches!(parse(&["-h".into()]), Ok(Invocation::Help)));
        assert!(matches!(
            parse(&["version".into()]),
            Ok(Invocation::Version)
        ));
        assert!(matches!(
            parse(&["--version".into()]),
            Ok(Invocation::Version)
        ));
        assert!(matches!(parse(&["-V".into()]), Ok(Invocation::Version)));
        assert!(matches!(
            parse(&["completions".into(), "fish".into()]),
            Ok(Invocation::CompletionsFish)
        ));
        assert!(matches!(
            parse(&["serve".into(), "--memory".into()]),
            Ok(Invocation::Serve(value)) if matches!(value.storage, Storage::Memory) && value.port == 2583 && !value.verbose
        ));
        assert!(matches!(
            parse(&["serve".into(), "--memory".into(), "--verbose".into()]),
            Ok(Invocation::Serve(value)) if matches!(value.storage, Storage::Memory) && value.verbose
        ));
        assert!(matches!(
            parse(&["create-account".into(), "--handle".into(), "alice.test".into()]),
            Ok(Invocation::CreateAccount(value)) if value.handle == "alice.test" && value.host == canonical_endpoint(([127, 0, 0, 1], 2583).into()) && !value.host_supplied
        ));
        assert!(matches!(
            parse(&["create-account".into(), "--handle".into(), "alice.test".into(), "--host".into(), "http://example.test".into()]),
            Ok(Invocation::CreateAccount(value)) if value.host == "http://example.test" && value.host_supplied
        ));
    }

    #[test]
    fn create_account_requires_a_tld_suffix() {
        let error = parse(&["create-account".into(), "--handle".into(), "alice".into()])
            .expect_err("a handle without a TLD suffix is rejected before any request");
        assert!(matches!(
            error,
            InvocationFailure::MissingRequiredArgument { .. }
        ));
        let rendered = error.to_string();
        assert!(rendered.contains("TLD suffix"), "{rendered}");
        assert!(rendered.contains("alice.test"), "{rendered}");
    }

    #[test]
    fn file_storage_uses_the_selected_state_root() {
        std::env::set_var("XDG_STATE_HOME", "/tmp/neco-state-test");
        assert_eq!(
            default_state_path(),
            PathBuf::from("/tmp/neco-state-test/necosystems/neco-atproto/pds")
        );
        std::env::remove_var("XDG_STATE_HOME");
    }

    #[test]
    fn memory_storage_rejects_file_storage_options() {
        let error = parse(&[
            "serve".into(),
            "--memory".into(),
            "--data-dir".into(),
            "/tmp/pds".into(),
        ])
        .expect_err("memory and file storage are exclusive");
        assert!(matches!(error, InvocationFailure::InvalidStorage));
        assert_eq!(error.to_string(), "--memory cannot use --data-dir");
    }

    #[test]
    fn invocation_port_failure_keeps_parse_source() {
        let failure = parse(&["serve".into(), "--port".into(), "abc".into()]).unwrap_err();
        assert!(matches!(failure, InvocationFailure::InvalidPort { .. }));
        let source = std::error::Error::source(&failure)
            .and_then(|err| err.downcast_ref::<std::num::ParseIntError>());
        assert!(source.is_some());
    }

    #[test]
    fn invocation_missing_argument_names_condition() {
        let failure = parse(&["serve".into(), "--port".into()]).unwrap_err();
        assert!(matches!(
            failure,
            InvocationFailure::MissingArgument { argument: "--port" }
        ));
        assert!(std::error::Error::source(&failure).is_none());
    }
}
