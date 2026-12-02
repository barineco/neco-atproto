use crate::{
    environment,
    failure::{CliFailure, SessionFailure},
    identity,
    session_store::FileSessionStore,
};
use neco_atproto::{
    credentials::SessionCredential, sdk, Client, ExecutionContext, RouteRole, RouteSelection,
    SessionTokenPurpose,
};
use neco_atproto_cli_interaction::{confirm_yn, Confirmation, InputFailure, ReplContext};
use std::io::{self, Write};

pub fn execute(force: bool) -> Result<String, CliFailure> {
    execute_with_confirm(force, confirm_yn)
}

pub fn execute_in_repl(force: bool, repl: &mut ReplContext) -> Result<String, CliFailure> {
    execute_with_confirm(force, |prompt| repl.confirm_yn(prompt))
}

fn execute_with_confirm(
    force: bool,
    mut confirm: impl FnMut(&str) -> Result<Confirmation, InputFailure>,
) -> Result<String, CliFailure> {
    let mut store = FileSessionStore::from_environment()?;
    let network = environment::configured()?.1;
    let session = store.active_session("logout", network)?;
    if matches!(session.credential(), SessionCredential::Bearer(_)) {
        let endpoint = session.binding().resource().as_str();
        let route =
            RouteSelection::new(endpoint, RouteRole::PdsAccount).map_err(SessionFailure::Route)?;
        let mut executor = identity::xrpc_executor(endpoint);
        let mut context =
            ExecutionContext::bearer(route, &mut executor, &session, SessionTokenPurpose::Refresh)?;
        if let Err(failure) = sdk::delete_session(&Client::new()?, &mut context) {
            if force {
                let _ = writeln!(
                    io::stderr().lock(),
                    "warning: could not contact server to revoke session ({failure}); removing local session"
                );
                store.remove_active().map_err(SessionFailure::Store)?;
                return Ok("logged out locally\n".into());
            }
            let _ = writeln!(
                io::stderr().lock(),
                "could not contact server to revoke session: {failure}"
            );
            return match confirm("Remove local session anyway? [y/N]: ")
                .map_err(SessionFailure::Input)?
            {
                Confirmation::Confirmed => {
                    store.remove_active().map_err(SessionFailure::Store)?;
                    Ok("logged out locally\n".into())
                }
                Confirmation::Interrupted => {
                    Err(CliFailure::Cancelled("logout cancelled by Ctrl-C".into()))
                }
                Confirmation::Cancelled | Confirmation::EndOfInput => Err(CliFailure::Cancelled(
                    "logout cancelled; pass --force to remove the local session without server confirmation"
                        .into(),
                )),
            };
        }
    }
    store.remove_active().map_err(SessionFailure::Store)?;
    Ok("logged out\n".into())
}
