use neco_atproto_core::{AtIdentifier, Did};
use neco_atproto_identity::{
    IdentityFailureKind, IdentityResolver, ResolutionEnvironment, ResolvingIdentity,
    StandardIdentityTransport, IDENTITY_HTTP_BODY_LIMITS,
};
use neco_atproto_xrpc::HttpHostAdapter;
use necoherence::network_effect::HostConfiguration;
use std::io::Write;

fn executor(endpoint: &str) -> HttpHostAdapter {
    HttpHostAdapter::new(
        endpoint,
        "identity example",
        HostConfiguration {
            request_body_limit: IDENTITY_HTTP_BODY_LIMITS.0.into(),
            response_body_limit: IDENTITY_HTTP_BODY_LIMITS.1.into(),
            cancellation: None,
            monotonic_clock: None,
        },
    )
}

fn web(host: &str) -> HttpHostAdapter {
    let scheme = if host.split(':').next() == Some("localhost") {
        "http"
    } else {
        "https"
    };
    executor(&format!("{scheme}://{host}"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 4 {
        return Err(
            "usage: resolve <handle> <handle-origin> <plc-origin> <public|development>".into(),
        );
    }
    let environment = match args[3].as_str() {
        "public" => ResolutionEnvironment::Public,
        "development" => ResolutionEnvironment::Development,
        _ => return Err("environment must be public or development".into()),
    };
    let mut resolver = ResolvingIdentity::new(
        StandardIdentityTransport::new(executor(&args[1]), executor(&args[2]), web),
        environment,
    );
    let identity = resolver.resolve_identity(&AtIdentifier::new(&args[0])?)?;
    let mut output = std::io::stdout().lock();
    writeln!(
        output,
        "handle={} did={} pds_endpoint={} document_bytes={}",
        args[0],
        identity.did().as_str(),
        identity
            .document()
            .pds_endpoint()
            .map_err(|failure| failure.clone())?
            .ok_or("PDS endpoint missing")?,
        necoherence::semantic_codegen_runtime::encode_json(identity.document().raw())?.len()
    )?;
    let missing = Did::new("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")?;
    let failure = resolver
        .resolve_did(&missing)
        .err()
        .ok_or("missing DID resolved")?;
    writeln!(
        output,
        "missing_did={} kind={:?} status={:?}",
        missing.as_str(),
        failure.kind(),
        failure
            .http_observation()
            .and_then(|response| response.status.to_u64())
    )?;
    if failure.kind() != IdentityFailureKind::DidNotFound {
        return Err(failure.into());
    }
    Ok(())
}
