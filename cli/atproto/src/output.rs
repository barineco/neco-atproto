use crate::{
    command::{self, COMMANDS},
    failure::{CliFailure, UsageFailure},
};
use neco_atproto_cli_interaction::InterruptibleOutput;
use std::{path::PathBuf, sync::atomic::AtomicBool};

pub fn help(name: Option<&str>) -> Result<String, UsageFailure> {
    let commands: Vec<_> = match name {
        Some(name) => vec![command::find(name).ok_or_else(|| UsageFailure {
            command: "help".into(),
            detail: format!("unknown command: {name}"),
        })?],
        None => COMMANDS.iter().collect(),
    };
    let mut text = String::from("Usage: neco-atproto-cli COMMAND\n");
    for command in commands {
        text.push_str(&format!("  {}\n    {}\n", command.syntax, command.summary));
    }
    if name.is_none() {
        text.push_str(
            "\nOptions:\n  -h, --help     Show help\n  -V, --version  Show version\n\nRunning with no command on a terminal starts an interactive REPL.\n",
        );
    }
    Ok(text)
}

pub fn version() -> String {
    format!(
        "neco-atproto-cli {} source_revision={}\n",
        env!("CARGO_PKG_VERSION"),
        option_env!("NECO_ATPROTO_SOURCE_REVISION").unwrap_or("unknown")
    )
}

pub fn stdout(text: &str) -> Result<(), CliFailure> {
    let failure = |error: std::io::Error| CliFailure::Io {
        operation: "write stdout",
        target: PathBuf::from("stdout"),
        kind: error.kind(),
    };
    let mut output = InterruptibleOutput::stdout().map_err(failure)?;
    output
        .write_all(text.as_bytes(), &AtomicBool::new(false))
        .map_err(failure)?;
    output.finish().map_err(failure)
}
