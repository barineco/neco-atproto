use crate::{config, environment, failure::CliFailure};
use neco_atproto_core::AtIdentifier;
use neco_atproto_identity::{
    IdentityFailure, IdentityFailureKind, IdentityInfo, IdentityResolver, ResolvingIdentity,
    StandardIdentityTransport, Witness, IDENTITY_HTTP_BODY_LIMITS,
};
use neco_atproto_xrpc::HttpHostAdapter;
use necoherence::network_effect::HostConfiguration;

fn identity_http_configuration() -> HostConfiguration {
    HostConfiguration {
        request_body_limit: IDENTITY_HTTP_BODY_LIMITS.0.into(),
        response_body_limit: IDENTITY_HTTP_BODY_LIMITS.1.into(),
        cancellation: None,
        monotonic_clock: None,
    }
}

fn identity_executor(endpoint: &str) -> HttpHostAdapter {
    HttpHostAdapter::new(endpoint, "neco-atproto-cli", identity_http_configuration())
}

pub fn xrpc_executor(endpoint: &str) -> HttpHostAdapter {
    HttpHostAdapter::new(
        endpoint,
        "neco-atproto-cli",
        neco_atproto::xrpc_http_configuration(),
    )
}

fn web(host: &str) -> HttpHostAdapter {
    let scheme = if host.split(':').next() == Some("localhost") {
        "http"
    } else {
        "https"
    };
    identity_executor(&format!("{scheme}://{host}"))
}

pub fn resolve(identifier: &str) -> Result<IdentityInfo, CliFailure> {
    let pds = config::get("pds-endpoint")?;
    let plc = config::get("plc-directory")?;
    let identifier = AtIdentifier::new(identifier).map_err(|failure| {
        CliFailure::Identity(
            IdentityFailure::new(
                IdentityFailureKind::InvalidSyntax,
                "resolve_identity",
                "CLI argument",
                "identifier",
                "invalid AT identifier",
            )
            .with_source(failure),
        )
    })?;
    let mut resolver = ResolvingIdentity::new(
        StandardIdentityTransport::new(identity_executor(&pds), identity_executor(&plc), web),
        environment::configured()?.0,
    );
    resolver
        .resolve_identity(&identifier)
        .map_err(CliFailure::Identity)
}

pub fn pds_endpoint(identity: &IdentityInfo) -> Result<&str, IdentityFailure> {
    identity
        .document()
        .pds_endpoint()
        .map_err(Clone::clone)?
        .ok_or_else(|| {
            IdentityFailure::new(
                IdentityFailureKind::ResolutionFailure,
                "resolve_pds_endpoint",
                identity.document().origin(),
                "service",
                "DID document has no PDS endpoint",
            )
            .with_witness(Witness::Did(identity.did().clone()))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_core::Nsid;
    use neco_atproto_xrpc::{execute_xrpc, XrpcBody, XrpcMethod, XrpcRequest};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    #[test]
    fn xrpc_executor_accepts_response_larger_than_identity_limit() {
        let configuration = neco_atproto::xrpc_http_configuration();
        assert_eq!(
            configuration.request_body_limit.to_u64(),
            Some(16 * 1024 * 1024)
        );
        assert_eq!(
            configuration.response_body_limit.to_u64(),
            Some(16 * 1024 * 1024)
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let body = vec![b'x'; 8 * 1024 + 1];
        let expected_body = body.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
        });
        let request = XrpcRequest::new(
            Nsid::new("com.example.largeResponse").unwrap(),
            XrpcMethod::Query,
            vec![],
            XrpcBody::Absent,
            vec![],
        )
        .unwrap();
        let response = execute_xrpc(&mut xrpc_executor(&endpoint), &request).unwrap();
        server.join().unwrap();
        assert_eq!(response.body(), expected_body);
    }
}
