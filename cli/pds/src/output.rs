use std::io::Write;

pub fn lifecycle(command: &str, message: &str) {
    let _ = writeln!(std::io::stderr(), "{command}: {message}");
}

pub fn operation_failure(host: &str, error: &neco_atproto::SdkFailure) -> String {
    if error.kind == neco_atproto::SdkFailureKind::Network {
        format!(
            "communication failure at {host}: {error}; if no PDS is running, start one with `neco-atproto-pds-cli serve`"
        )
    } else {
        format!("operation=com.atproto.server.createAccount host={host} error={error}")
    }
}
