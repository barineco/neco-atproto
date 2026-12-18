use std::collections::BTreeSet;

use neco_atproto_core::Did;

mod auth;
mod handlers;
mod invite;
mod paging;
mod projection;
mod routes;
mod stats;

#[cfg(test)]
pub(crate) use handlers::handle_get_account_info;
#[allow(unused_imports)]
pub(crate) use invite::{
    admit_in_view, append_consumed_invite_use, consume_invite_code, release_invite_code,
    reserve_invite_code, InviteAdmission, InviteCodeRecord, InviteLedger, InviteUse,
    InviteUseState,
};
pub use routes::ADMIN_OAUTH_SCOPE;
pub(crate) use routes::{is_admin_or_health_path, ADMIN_ROUTES};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AdminConfig {
    pub(crate) password: Option<String>,
    pub(crate) invite_code_required: bool,
    pub(crate) admin_dids: BTreeSet<Did>,
}

impl AdminConfig {
    pub(crate) fn is_admin_did(&self, did: &Did) -> bool {
        self.admin_dids.contains(did)
    }

    pub(crate) fn is_admin_did_str(&self, did: &str) -> bool {
        Did::new(did).is_ok_and(|parsed| self.admin_dids.contains(&parsed))
    }
}

pub(crate) fn scope_includes_admin(scope: &str) -> bool {
    scope
        .split_whitespace()
        .any(|token| token == ADMIN_OAUTH_SCOPE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_includes_admin_matches_exact_whitespace_delimited_token() {
        assert!(scope_includes_admin("atproto neco:pds.admin"));
        assert!(scope_includes_admin("neco:pds.admin"));
        assert!(scope_includes_admin(
            "atproto\tneco:pds.admin transition:generic"
        ));
        assert!(!scope_includes_admin("atproto transition:generic"));
        assert!(!scope_includes_admin("atproto neco:pds.admin.extra"));
        assert!(!scope_includes_admin("atproto prefix:neco:pds.admin"));
        assert!(!scope_includes_admin(""));
    }

    #[test]
    fn admin_config_checks_registered_admin_dids() {
        let admin_did = Did::new("did:plc:admin000000000000000000").expect("valid did");
        let other_did = Did::new("did:plc:user0000000000000000000").expect("valid did");
        let mut config = AdminConfig::default();
        assert!(!config.is_admin_did(&admin_did));
        assert!(!config.is_admin_did_str(admin_did.as_str()));
        config.admin_dids.insert(admin_did.clone());
        assert!(config.is_admin_did(&admin_did));
        assert!(config.is_admin_did_str(admin_did.as_str()));
        assert!(!config.is_admin_did(&other_did));
        assert!(!config.is_admin_did_str(other_did.as_str()));
        assert!(!config.is_admin_did_str("not-a-did"));
    }
}
