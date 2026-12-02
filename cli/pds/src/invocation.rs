use std::path::PathBuf;

use neco_atproto_pds::local_runtime::canonical_endpoint;

use crate::command_table::{self, Command};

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

pub fn parse(arguments: &[String]) -> Result<Invocation, String> {
    parse_with_terminal(arguments, false)
}

pub fn parse_with_terminal(arguments: &[String], interactive: bool) -> Result<Invocation, String> {
    let Some(command) = arguments.first().map(String::as_str) else {
        return Ok(if interactive {
            Invocation::Repl
        } else {
            Invocation::Help
        });
    };
    let declaration = command_table::find(command)
        .filter(|item| item.direct)
        .ok_or_else(|| format!("unknown command: {command}"))?;
    match declaration.command {
        Command::Serve => parse_serve(&arguments[1..]),
        Command::CreateAccount => parse_create_account(&arguments[1..]),
        Command::Repl => {
            if arguments.len() == 1 {
                Ok(Invocation::Repl)
            } else if arguments.len() == 2 && matches!(arguments[1].as_str(), "--help" | "-h") {
                Ok(Invocation::Help)
            } else {
                Err("repl accepts no arguments".into())
            }
        }
        Command::Completions => {
            if arguments.len() == 2 && arguments[1] == "fish" {
                Ok(Invocation::CompletionsFish)
            } else if arguments.len() == 2 && matches!(arguments[1].as_str(), "--help" | "-h") {
                Ok(Invocation::Help)
            } else {
                Err("completions requires fish".into())
            }
        }
        Command::Version => {
            if arguments.len() == 1 {
                Ok(Invocation::Version)
            } else {
                Err("version accepts no arguments".into())
            }
        }
        Command::Help => {
            if arguments.len() == 1 {
                Ok(Invocation::Help)
            } else {
                Err("help accepts no arguments".into())
            }
        }
        Command::Status | Command::Stop | Command::Exit => {
            unreachable!("REPL-only commands are excluded above")
        }
    }
}

fn parse_serve(arguments: &[String]) -> Result<Invocation, String> {
    let mut port = 2583;
    let mut data_dir = None;
    let mut memory = false;
    let mut verbose = false;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--port" => {
                index += 1;
                let value = arguments.get(index).ok_or("--port requires N")?;
                port = value.parse().map_err(|_| "--port requires u16")?;
            }
            "--data-dir" => {
                index += 1;
                data_dir = Some(PathBuf::from(
                    arguments.get(index).ok_or("--data-dir requires PATH")?,
                ));
            }
            "--memory" => memory = true,
            "--verbose" | "-v" => verbose = true,
            "--help" | "-h" => return Ok(Invocation::Help),
            option => return Err(format!("unknown serve option: {option}")),
        }
        index += 1;
    }
    if memory && data_dir.is_some() {
        return Err("--memory cannot use --data-dir".into());
    }
    let storage = if memory {
        Storage::Memory
    } else {
        Storage::File(data_dir.unwrap_or_else(default_state_path))
    };
    Ok(Invocation::Serve(ServeInvocation {
        port,
        storage,
        verbose,
    }))
}

fn parse_create_account(arguments: &[String]) -> Result<Invocation, String> {
    let mut handle = None;
    let mut host = canonical_endpoint(([127, 0, 0, 1], 2583).into());
    let mut host_supplied = false;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "--handle" => {
                index += 1;
                handle = Some(arguments.get(index).ok_or("--handle requires H")?.clone());
            }
            "--host" => {
                index += 1;
                host = arguments.get(index).ok_or("--host requires URL")?.clone();
                host_supplied = true;
            }
            "--help" | "-h" => return Ok(Invocation::Help),
            option => return Err(format!("unknown create-account option: {option}")),
        }
        index += 1;
    }
    let handle = handle.ok_or("create-account requires --handle H")?;
    if !handle.contains('.') {
        return Err(
            "create-account handle requires a TLD suffix; a locally started PDS for development has no delegated domain, so use <name>.test (e.g. alice.test)"
                .into(),
        );
    }
    Ok(Invocation::CreateAccount(CreateAccountInvocation {
        handle,
        host,
        host_supplied,
    }))
}

pub fn default_state_path() -> PathBuf {
    if let Some(path) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(path).join("necosystems/neco-atproto/pds");
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|path| path.join(".local/state/necosystems/neco-atproto/pds"))
        .unwrap_or_else(|| PathBuf::from(".local/state/necosystems/neco-atproto/pds"))
}

#[cfg(test)]
mod tests {
    use super::{default_state_path, parse, parse_with_terminal, Invocation, Storage};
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
        assert!(error.contains("TLD suffix"), "{error}");
        assert!(error.contains("alice.test"), "{error}");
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
        assert_eq!(error, "--memory cannot use --data-dir");
    }
}
