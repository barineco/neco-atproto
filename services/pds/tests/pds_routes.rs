use neco_atproto_pds::{xrpc_route_table, XrpcRouteAuth as Auth, XrpcRouteMethod as Method};

const BASELINE: &[(&str, Method, Auth)] = &[
    ("app.bsky.actor.getPreferences", Method::Get, Auth::Access),
    ("app.bsky.actor.getProfile", Method::Get, Auth::Access),
    ("app.bsky.actor.putPreferences", Method::Post, Auth::Access),
    ("app.bsky.feed.getAuthorFeed", Method::Get, Auth::None),
    ("app.bsky.feed.getTimeline", Method::Get, Auth::Access),
    ("app.bsky.feed.getPostThread", Method::Get, Auth::None),
    (
        "app.bsky.notification.listNotifications",
        Method::Get,
        Auth::Access,
    ),
    (
        "com.atproto.identity.getRecommendedDidCredentials",
        Method::Get,
        Auth::Access,
    ),
    (
        "com.atproto.identity.requestPlcOperationSignature",
        Method::Post,
        Auth::Access,
    ),
    (
        "com.atproto.identity.resolveHandle",
        Method::Get,
        Auth::None,
    ),
    (
        "com.atproto.identity.signPlcOperation",
        Method::Post,
        Auth::Access,
    ),
    (
        "com.atproto.identity.submitPlcOperation",
        Method::Post,
        Auth::Access,
    ),
    ("com.atproto.repo.createRecord", Method::Post, Auth::Access),
    ("com.atproto.repo.deleteRecord", Method::Post, Auth::Access),
    ("com.atproto.repo.describeRepo", Method::Get, Auth::None),
    ("com.atproto.repo.getRecord", Method::Get, Auth::None),
    ("com.atproto.repo.listRecords", Method::Get, Auth::None),
    ("com.atproto.repo.putRecord", Method::Post, Auth::Access),
    ("com.atproto.repo.applyWrites", Method::Post, Auth::Access),
    ("com.atproto.repo.uploadBlob", Method::Post, Auth::Access),
    ("com.atproto.repo.importRepo", Method::Post, Auth::Access),
    (
        "com.atproto.repo.listMissingBlobs",
        Method::Get,
        Auth::Access,
    ),
    ("com.atproto.server.createAccount", Method::Post, Auth::None),
    (
        "com.atproto.server.reserveSigningKey",
        Method::Post,
        Auth::None,
    ),
    ("com.atproto.server.createSession", Method::Post, Auth::None),
    (
        "com.atproto.server.activateAccount",
        Method::Post,
        Auth::Access,
    ),
    (
        "com.atproto.server.deactivateAccount",
        Method::Post,
        Auth::Access,
    ),
    (
        "com.atproto.server.deleteAccount",
        Method::Post,
        Auth::Access,
    ),
    (
        "com.atproto.server.checkAccountStatus",
        Method::Get,
        Auth::Access,
    ),
    (
        "com.atproto.server.requestAccountDelete",
        Method::Post,
        Auth::Access,
    ),
    (
        "com.atproto.server.deleteSession",
        Method::Post,
        Auth::Refresh,
    ),
    ("com.atproto.server.describeServer", Method::Get, Auth::None),
    ("com.atproto.server.getSession", Method::Get, Auth::Access),
    (
        "com.atproto.server.refreshSession",
        Method::Post,
        Auth::Refresh,
    ),
    ("com.atproto.sync.getBlob", Method::Get, Auth::None),
    ("com.atproto.sync.getRepo", Method::Get, Auth::None),
    ("com.atproto.sync.getRecord", Method::Get, Auth::None),
];

#[test]
fn route_table_matches_the_independent_route_baseline() {
    let actual: Vec<_> = xrpc_route_table()
        .iter()
        .map(|route| (route.nsid, route.method, route.auth))
        .collect();
    assert_eq!(actual, BASELINE);
}
