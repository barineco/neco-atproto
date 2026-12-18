use crate::{environment, failure::CliFailure, identity, session_store::FileSessionStore};
use neco_atproto::credentials::SessionCredential;
use neco_atproto_identity::HandleStatus;

pub fn execute(verbose: bool) -> Result<String, CliFailure> {
    let mut store = FileSessionStore::from_environment()?;
    let network = environment::configured()?.1;
    let record = store
        .active_session("whoami", network)
        .map_err(CliFailure::Session)?;
    let session = record.value;
    let did = session.binding().did().as_str().to_owned();
    let endpoint = session.binding().resource().as_str().to_owned();
    let auth = match session.credential() {
        SessionCredential::Bearer(_) => "app-password",
        SessionCredential::OAuthDpop(_) => "oauth",
    };
    let identity = identity::resolve(&did)?;
    let mut text = format_identity(&did, identity.handle_status());
    if verbose {
        text.push_str(&format!("endpoint={endpoint} auth={auth}\n"));
    }
    Ok(text)
}

#[cfg(test)]
fn stored_did(
    store: &mut FileSessionStore,
    network: neco_atproto::oauth::OAuthNetwork,
) -> Result<String, CliFailure> {
    let record = store
        .active_session("whoami", network)
        .map_err(CliFailure::Session)?;
    Ok(record.value.binding().did().as_str().to_owned())
}

fn format_identity(did: &str, status: &HandleStatus) -> String {
    match status {
        HandleStatus::Verified(handle) => format!(
            "did={did} handle={} handle_status=verified\n",
            handle.as_str()
        ),
        HandleStatus::Invalid { claimed, cause } => format!(
            "did={did} handle={} handle_status=invalid reason={cause}\n",
            claimed
                .as_ref()
                .map(|handle| handle.as_str())
                .unwrap_or("none")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto::{
        credentials::StoredSession,
        oauth::{OAuthNetwork, OAuthSessionStore},
    };
    use neco_atproto_core::Handle;
    use neco_atproto_identity::{IdentityFailure, IdentityFailureKind};

    #[test]
    fn stored_session_binding_supplies_the_account_did() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = FileSessionStore::new(directory.path().to_owned());
        let session = StoredSession::bearer(
            neco_atproto_core::Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa").unwrap(),
            neco_atproto::HttpUrl::parse("http://127.0.0.1:2583").unwrap(),
            "access".into(),
            Some("refresh".into()),
        )
        .unwrap();
        store
            .replace_active(
                neco_atproto::oauth::slot::SessionRevision::ABSENT,
                neco_atproto::oauth::slot::Occupant::Session(session),
            )
            .unwrap();

        assert_eq!(
            stored_did(&mut store, OAuthNetwork::Development).unwrap(),
            "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
        );
    }

    #[test]
    fn verified_handle_uses_the_public_status_label() {
        let status = HandleStatus::Verified(Handle::new("account.test").unwrap());
        assert_eq!(
            format_identity("did:plc:account", &status),
            "did=did:plc:account handle=account.test handle_status=verified\n"
        );
    }

    #[test]
    fn invalid_handle_keeps_claim_and_failure_reason() {
        for (claimed, expected) in [
            (Some(Handle::new("account.test").unwrap()), "account.test"),
            (None, "none"),
        ] {
            let status = HandleStatus::Invalid {
                claimed,
                cause: IdentityFailure::new(
                    IdentityFailureKind::HandleNotVerified,
                    "verify_handle",
                    "DID document",
                    "alsoKnownAs",
                    "backlink DID differs from document DID",
                ),
            };
            assert_eq!(
                format_identity("did:plc:account", &status),
                format!("did=did:plc:account handle={expected} handle_status=invalid reason=handle could not be verified: alsoKnownAs: backlink DID differs from document DID ( verify_handle at DID document )\n")
            );
        }
    }
}
