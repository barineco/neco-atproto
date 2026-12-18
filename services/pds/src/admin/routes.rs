// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto_server_core::http_host::{Request, Response};

use crate::builder::SharedState;
use crate::routes::XrpcRouteMethod;

use super::handlers;

pub const ADMIN_OAUTH_SCOPE: &str = "neco:pds.admin";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdminAccess {
    Basic,
    Public,
}

#[derive(Clone, Copy)]
pub(crate) struct AdminRoute {
    pub(crate) path: &'static str,
    pub(crate) method: XrpcRouteMethod,
    pub(crate) handler: fn(Request, SharedState) -> Response,
    pub(crate) access: AdminAccess,
}

pub(crate) const ADMIN_ROUTES: &[AdminRoute] = &[
    AdminRoute {
        path: "/xrpc/_health",
        method: XrpcRouteMethod::Get,
        handler: handlers::handle_health_route,
        access: AdminAccess::Public,
    },
    AdminRoute {
        path: "/xrpc/com.atproto.admin.getAccountInfo",
        method: XrpcRouteMethod::Get,
        handler: handlers::handle_get_account_info,
        access: AdminAccess::Basic,
    },
    AdminRoute {
        path: "/xrpc/neco.pds.admin.listAccounts",
        method: XrpcRouteMethod::Get,
        handler: handlers::handle_list_accounts,
        access: AdminAccess::Basic,
    },
    AdminRoute {
        path: "/xrpc/com.atproto.admin.updateSubjectStatus",
        method: XrpcRouteMethod::Post,
        handler: handlers::handle_update_subject_status,
        access: AdminAccess::Basic,
    },
    AdminRoute {
        path: "/xrpc/neco.pds.admin.updateAccountStatus",
        method: XrpcRouteMethod::Post,
        handler: handlers::handle_update_account_status,
        access: AdminAccess::Basic,
    },
    AdminRoute {
        path: "/xrpc/com.atproto.server.createInviteCode",
        method: XrpcRouteMethod::Post,
        handler: handlers::handle_create_invite_code,
        access: AdminAccess::Basic,
    },
    AdminRoute {
        path: "/xrpc/neco.pds.admin.listInviteCodes",
        method: XrpcRouteMethod::Get,
        handler: handlers::handle_list_invite_codes,
        access: AdminAccess::Basic,
    },
    AdminRoute {
        path: "/xrpc/com.atproto.admin.disableInviteCodes",
        method: XrpcRouteMethod::Post,
        handler: handlers::handle_disable_invite_codes,
        access: AdminAccess::Basic,
    },
    AdminRoute {
        path: "/xrpc/neco.pds.admin.listRepos",
        method: XrpcRouteMethod::Get,
        handler: handlers::handle_list_repos,
        access: AdminAccess::Basic,
    },
    AdminRoute {
        path: "/xrpc/neco.pds.admin.getServerStats",
        method: XrpcRouteMethod::Get,
        handler: handlers::handle_get_server_stats,
        access: AdminAccess::Basic,
    },
];

pub(crate) fn admin_access(path: &str) -> Option<AdminAccess> {
    ADMIN_ROUTES
        .iter()
        .find(|route| route.path == path)
        .map(|route| route.access)
}

pub(crate) fn is_admin_or_health_path(path: &str) -> bool {
    matches!(
        admin_access(path),
        Some(AdminAccess::Basic | AdminAccess::Public)
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use neco_atproto_core::Did;
    use neco_atproto_server_core::http_host::http::{Method, StatusCode};
    use neco_atproto_server_core::http_host::Request;

    use crate::PdsBuilder;

    use super::*;

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let mut fut = pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("router future unexpectedly yielded Pending"),
        }
    }

    #[test]
    fn route_table_is_single_source() {
        assert_eq!(ADMIN_ROUTES.len(), 10);
        let mut unique_paths = BTreeSet::new();
        let mut public_count = 0usize;
        let mut basic_count = 0usize;
        for route in ADMIN_ROUTES {
            assert!(unique_paths.insert(route.path));
            assert!(is_admin_or_health_path(route.path));
            match route.access {
                AdminAccess::Public => {
                    assert_eq!(route.path, "/xrpc/_health");
                    public_count += 1;
                }
                AdminAccess::Basic => basic_count += 1,
            }
        }
        assert_eq!(public_count, 1);
        assert_eq!(basic_count, 9);
        assert!(!is_admin_or_health_path(
            "/xrpc/com.atproto.server.getSession"
        ));

        let app = PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
            .jwt_secret([0x11; 32])
            .build_test_fixture();
        let router = app.into_router();
        for route in ADMIN_ROUTES {
            let method = match route.method {
                XrpcRouteMethod::Get => Method::Get,
                XrpcRouteMethod::Post => Method::Post,
            };
            let req = Request::new(method, route.path);
            let resp = block_on_ready(router.handle(req));
            match route.access {
                AdminAccess::Public => assert_eq!(resp.status(), StatusCode::OK),
                AdminAccess::Basic => assert_eq!(resp.status(), StatusCode::UNAUTHORIZED),
            }
        }
    }
}
