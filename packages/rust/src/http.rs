use necoherence::network_effect::HostConfiguration;

pub fn xrpc_http_configuration() -> HostConfiguration {
    HostConfiguration {
        request_body_limit: (16 * 1024 * 1024u64).into(),
        response_body_limit: (16 * 1024 * 1024u64).into(),
        cancellation: None,
        monotonic_clock: None,
    }
}
