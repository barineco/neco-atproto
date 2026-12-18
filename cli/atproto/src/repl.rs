use crate::{
    command, config, failure::CliFailure, goal, invocation::Invocation, login, logout, oauth_login,
    output, post, read, whoami,
};
use neco_atproto_cli_interaction::{
    lifecycle, run_repl, split_shell_words, InputEvent, ReplContext, ReplDecision,
};
use std::io::{self, Write};

pub fn execute() -> Result<String, CliFailure> {
    run_repl("neco-atproto-cli> ", |event, context| match event {
        InputEvent::Interrupted => {
            emit_error(&lifecycle("input", "cancelled by Ctrl-C"))?;
            Ok(ReplDecision::Continue)
        }
        InputEvent::EndOfInput => Ok(ReplDecision::Exit),
        InputEvent::Value(line) => {
            let words = match split_shell_words(&line) {
                Ok(words) => words,
                Err(error) => {
                    emit_error(&format!("usage: {error}"))?;
                    return Ok(ReplDecision::Continue);
                }
            };
            if words.is_empty() {
                return Ok(ReplDecision::Continue);
            }
            if matches!(words.as_slice(), [cmd] if cmd == "exit" || cmd == "quit") {
                return Ok(ReplDecision::Exit);
            }
            match dispatch_line(&words, context) {
                Ok(text) => {
                    if !text.is_empty() {
                        emit_output(&text)?;
                    }
                }
                Err(failure) => {
                    emit_error(&failure.to_string())?;
                }
            }
            Ok(ReplDecision::Continue)
        }
    })
    .map_err(CliFailure::Cancelled)?;
    Ok(String::new())
}

fn dispatch_line(words: &[String], context: &mut ReplContext) -> Result<String, CliFailure> {
    match command::parse_with_terminal(words, false).map_err(CliFailure::Usage)? {
        Invocation::Help(name) => {
            let mut text = output::help(name.as_deref()).map_err(CliFailure::Usage)?;
            if name.is_none() {
                text.push_str("  exit\n    Exit the interactive session\n");
            }
            Ok(text)
        }
        Invocation::Version => Ok(output::version()),
        Invocation::Repl => Err(CliFailure::Cancelled(
            "already running an interactive session".into(),
        )),
        Invocation::Config(invocation) => config::execute(invocation),
        Invocation::LoginAppPassword { identifier } => login::execute_in_repl(&identifier, context),
        Invocation::LoginOAuth { handle, no_browser } => oauth_login::execute(&handle, no_browser),
        Invocation::Whoami { verbose } => whoami::execute(verbose),
        Invocation::Read(invocation) => read::execute(invocation),
        Invocation::Post { text, yes } => post::execute_in_repl(&text, yes, context),
        Invocation::Logout { force } => logout::execute_in_repl(force, context),
        Invocation::Goal(invocation) => goal::execute(invocation),
    }
}

fn emit_output(text: &str) -> Result<(), String> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|error| format!("interactive output cannot be written: {error}"))
}

fn emit_error(text: &str) -> Result<(), String> {
    let mut stderr = io::stderr().lock();
    writeln!(stderr, "{text}")
        .map_err(|error| format!("interactive error cannot be written: {error}"))
}
