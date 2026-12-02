use crate::{
    failure::{CliFailure, SessionFailure},
    identity,
    session_store::FileSessionStore,
};
use neco_atproto::{
    credentials::StoredSession, lexicon::com_atproto_server_createSession__defs_main_input_schema,
    oauth::OAuthSessionStore, sdk, Client, ExecutionContext, RouteRole, RouteSelection,
};
use neco_atproto_cli_interaction::{read_hidden_secret, InputEvent, InputFailure, ReplContext};
use neco_atproto_core::Did;
use neco_atproto_identity::{IdentityFailure, IdentityFailureKind};
use necoherence::exact_json::JsonValue;

pub fn execute(identifier: &str) -> Result<String, CliFailure> {
    execute_with_reader(identifier, || read_hidden_secret("App password: "))
}

pub fn execute_in_repl(identifier: &str, repl: &mut ReplContext) -> Result<String, CliFailure> {
    execute_with_reader(identifier, || repl.read_hidden_secret("App password: "))
}

fn execute_with_reader(
    identifier: &str,
    read_secret: impl FnOnce() -> Result<InputEvent, InputFailure>,
) -> Result<String, CliFailure> {
    let identity = identity::resolve(identifier)?;
    let endpoint = identity::pds_endpoint(&identity)?;
    let route =
        RouteSelection::new(endpoint, RouteRole::PdsAccount).map_err(SessionFailure::Route)?;
    let origin = route.origin().as_url().clone();
    let password = match read_secret().map_err(SessionFailure::Input)? {
        InputEvent::Value(password) => password,
        InputEvent::Interrupted => return Err(SessionFailure::Interrupted.into()),
        InputEvent::EndOfInput => return Err(SessionFailure::EndOfInput.into()),
    };
    let mut executor = identity::xrpc_executor(origin.as_str());
    let mut context = ExecutionContext::anonymous(route, &mut executor)?;
    let response = sdk::create_session(
        &Client::new()?,
        &mut context,
        com_atproto_server_createSession__defs_main_input_schema {
            allowTakendown: None,
            authFactorToken: None,
            identifier: Some(JsonValue::Str(identifier.to_owned())),
            password: Some(JsonValue::Str(password)),
            extras: Vec::new(),
        },
    )?
    .output;
    let did = field(response.did, "did")?;
    let did = Did::new(&did).map_err(|failure| {
        IdentityFailure::new(
            IdentityFailureKind::MalformedResponse,
            "create_session",
            origin.as_str(),
            "did",
            "invalid session DID",
        )
        .with_witness(format!("{:?}", failure))
    })?;
    let access = field(response.accessJwt, "accessJwt")?;
    let refresh = field(response.refreshJwt, "refreshJwt")?;
    let session = StoredSession::bearer(did, origin, access, Some(refresh))
        .map_err(SessionFailure::Credential)?;
    let bytes = session.encode().map_err(SessionFailure::Credential)?;
    FileSessionStore::from_environment()?
        .save(&session.store_key(), &bytes)
        .map_err(SessionFailure::Store)?;
    Ok(format!(
        "logged in did={}\n",
        session.binding().did().as_str()
    ))
}

pub(crate) fn field(
    value: Option<JsonValue>,
    field: &'static str,
) -> Result<String, SessionFailure> {
    match &value {
        Some(JsonValue::Str(value)) => Ok(value.clone()),
        _ => Err(SessionFailure::MissingField { field }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_session_fields_identify_the_field() {
        for name in ["did", "accessJwt", "refreshJwt"] {
            assert!(
                matches!(field(None, name), Err(SessionFailure::MissingField { field }) if field == name)
            );
            assert!(
                matches!(field(Some(JsonValue::Bool(true)), name), Err(SessionFailure::MissingField { field }) if field == name)
            );
        }
    }
}
