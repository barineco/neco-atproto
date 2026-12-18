#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectCommand {
    Serve,
    CreateAccount,
    Repl,
    Completions,
    Version,
    Help,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplCommand {
    Serve,
    CreateAccount,
    Version,
    Help,
    Status,
    Stop,
    Exit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Serve,
    CreateAccount,
    Repl,
    Completions,
    Version,
    Help,
    Status,
    Stop,
    Exit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandDeclaration {
    pub command: Command,
    pub name: &'static str,
    pub syntax: &'static str,
    pub direct: bool,
    pub repl: bool,
    pub fish: bool,
}

pub const COMMANDS: &[CommandDeclaration] = &[
    CommandDeclaration {
        command: Command::Serve,
        name: "serve",
        syntax: "serve [--port N] [--data-dir PATH] [--memory] [--verbose|-v]",
        direct: true,
        repl: true,
        fish: true,
    },
    CommandDeclaration {
        command: Command::CreateAccount,
        name: "create-account",
        syntax: "create-account --handle HANDLE [--host URL]",
        direct: true,
        repl: true,
        fish: true,
    },
    CommandDeclaration {
        command: Command::Repl,
        name: "repl",
        syntax: "repl",
        direct: true,
        repl: false,
        fish: true,
    },
    CommandDeclaration {
        command: Command::Completions,
        name: "completions",
        syntax: "completions fish",
        direct: true,
        repl: false,
        fish: true,
    },
    CommandDeclaration {
        command: Command::Version,
        name: "version",
        syntax: "version",
        direct: true,
        repl: true,
        fish: true,
    },
    CommandDeclaration {
        command: Command::Help,
        name: "help",
        syntax: "help",
        direct: true,
        repl: true,
        fish: true,
    },
    CommandDeclaration {
        command: Command::Status,
        name: "status",
        syntax: "status [--verbose|-v]",
        direct: false,
        repl: true,
        fish: false,
    },
    CommandDeclaration {
        command: Command::Stop,
        name: "stop",
        syntax: "stop",
        direct: false,
        repl: true,
        fish: false,
    },
    CommandDeclaration {
        command: Command::Exit,
        name: "exit",
        syntax: "exit",
        direct: false,
        repl: true,
        fish: false,
    },
];
pub const SERVE_OPTIONS: &[&str] = &["--port", "--data-dir", "--memory", "--verbose", "--help"];
pub const CREATE_ACCOUNT_OPTIONS: &[&str] = &["--handle", "--host", "--help"];
pub const COMPLETION_VALUES: &[&str] = &["fish"];
pub fn find(name: &str) -> Option<CommandDeclaration> {
    COMMANDS.iter().copied().find(|item| {
        item.name == name
            || (item.command == Command::Help && matches!(name, "--help" | "-h"))
            || (item.command == Command::Version && matches!(name, "--version" | "-V"))
            || (item.command == Command::Exit && name == "quit")
    })
}
pub fn find_direct(name: &str) -> Option<DirectCommand> {
    find(name).and_then(|item| match item.command {
        Command::Serve if item.direct => Some(DirectCommand::Serve),
        Command::CreateAccount if item.direct => Some(DirectCommand::CreateAccount),
        Command::Repl if item.direct => Some(DirectCommand::Repl),
        Command::Completions if item.direct => Some(DirectCommand::Completions),
        Command::Version if item.direct => Some(DirectCommand::Version),
        Command::Help if item.direct => Some(DirectCommand::Help),
        Command::Serve
        | Command::CreateAccount
        | Command::Repl
        | Command::Completions
        | Command::Version
        | Command::Help
        | Command::Status
        | Command::Stop
        | Command::Exit => None,
    })
}
pub fn find_repl(name: &str) -> Option<ReplCommand> {
    find(name).and_then(|item| match item.command {
        Command::Serve if item.repl => Some(ReplCommand::Serve),
        Command::CreateAccount if item.repl => Some(ReplCommand::CreateAccount),
        Command::Version if item.repl => Some(ReplCommand::Version),
        Command::Help if item.repl => Some(ReplCommand::Help),
        Command::Status if item.repl => Some(ReplCommand::Status),
        Command::Stop if item.repl => Some(ReplCommand::Stop),
        Command::Exit if item.repl => Some(ReplCommand::Exit),
        Command::Serve
        | Command::CreateAccount
        | Command::Version
        | Command::Help
        | Command::Status
        | Command::Stop
        | Command::Exit
        | Command::Repl
        | Command::Completions => None,
    })
}
pub fn option_names() -> impl Iterator<Item = &'static str> {
    SERVE_OPTIONS
        .iter()
        .copied()
        .chain(CREATE_ACCOUNT_OPTIONS.iter().copied())
}
pub fn names() -> impl Iterator<Item = &'static str> {
    COMMANDS
        .iter()
        .filter(|item| item.direct)
        .map(|item| item.name)
}
pub fn fish_names() -> impl Iterator<Item = &'static str> {
    COMMANDS
        .iter()
        .filter(|item| item.fish)
        .map(|item| item.name)
}
pub fn usage() -> String {
    let commands = COMMANDS
        .iter()
        .filter(|item| item.direct)
        .map(|item| format!("  neco-atproto-pds-cli {}", item.syntax))
        .collect::<Vec<_>>()
        .join("\n");
    format!("Usage: neco-atproto-pds-cli <command>\n\nCommands:\n{commands}\n")
}
pub fn help_text() -> String {
    format!("{}\nOptions:\n  -h, --help     Show help\n  -V, --version  Show version\n\nDetails:\n  Running with no command on a terminal starts a REPL; use 'repl' to start a REPL explicitly.\n  Direct serve listens in the foreground on http://127.0.0.1:2583 by default.\n  Pass --verbose (-v) to serve or status for read-only diagnostic details.\n  File storage is selected by default at $XDG_STATE_HOME/necosystems/neco-atproto/pds, or $HOME/.local/state/necosystems/neco-atproto/pds. File state persists across restarts.\n  --memory keeps state only for the process and cannot use --data-dir.\n  create-account reads a password once from a terminal-hidden prompt; credentials are never read from argv or environment variables, and Session is never saved.\n  Handles require a TLD suffix. A PDS on a public domain uses that domain; a locally started PDS for development has no delegated domain, so use a .test suffix such as alice.test.\n", usage())
}
pub fn repl_help_text() -> String {
    let commands = COMMANDS
        .iter()
        .filter(|item| item.repl)
        .map(|item| format!("  {}", item.syntax))
        .collect::<Vec<_>>()
        .join("\n");
    format!("REPL commands:\n{commands}\n")
}
