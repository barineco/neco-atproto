#![allow(clippy::result_large_err, clippy::large_enum_variant)]

mod browser;
pub mod command;
pub mod config;
pub mod environment;
pub mod failure;
pub mod goal;
pub mod identity;
pub mod invocation;
pub mod login;
pub mod logout;
mod oauth_callback;
pub mod oauth_login;
pub mod output;
pub mod post;
pub mod read;
pub mod repl;
#[cfg(feature = "session-barrier")]
mod session_barrier;
mod session_context;
pub mod session_lock;
pub mod session_store;
pub mod whoami;

use failure::CliFailure;
use invocation::Invocation;
use neco_atproto_cli_interaction::stdin_is_terminal;

pub fn run(arguments: &[String]) -> Result<String, CliFailure> {
    run_with_terminal(arguments, stdin_is_terminal())
}

pub fn run_with_terminal(arguments: &[String], interactive: bool) -> Result<String, CliFailure> {
    match command::parse_with_terminal(arguments, interactive).map_err(CliFailure::Usage)? {
        Invocation::Help(name) => output::help(name.as_deref()).map_err(CliFailure::Usage),
        Invocation::Version => Ok(output::version()),
        Invocation::Repl => repl::execute(),
        Invocation::Config(invocation) => config::execute(invocation),
        Invocation::LoginAppPassword { identifier } => login::execute(&identifier),
        Invocation::LoginOAuth { handle, no_browser } => oauth_login::execute(&handle, no_browser),
        Invocation::Whoami { verbose } => whoami::execute(verbose),
        Invocation::Read(invocation) => read::execute(invocation),
        Invocation::Post { text, yes } => post::execute(&text, yes),
        Invocation::Logout { force } => logout::execute(force),
        Invocation::Goal(invocation) => goal::execute(invocation),
    }
}
