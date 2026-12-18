use crate::{config, failure::CliFailure};
use neco_atproto::oauth::OAuthNetwork;
use neco_atproto_identity::{IdentityFailure, IdentityFailureKind, ResolutionEnvironment};
use url::{Host, Url};

pub fn select(endpoint: &Url) -> (ResolutionEnvironment, OAuthNetwork) {
    let development = match endpoint.host() {
        Some(Host::Domain(host)) => host == "localhost" || host.ends_with(".localhost"),
        Some(Host::Ipv4(address)) => address == std::net::Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(address)) => address == std::net::Ipv6Addr::LOCALHOST,
        None => false,
    };
    if development {
        (
            ResolutionEnvironment::Development,
            OAuthNetwork::Development,
        )
    } else {
        (ResolutionEnvironment::Public, OAuthNetwork::Public)
    }
}

pub fn configured() -> Result<(ResolutionEnvironment, OAuthNetwork), CliFailure> {
    let pds = config::get("pds-endpoint")?;
    let endpoint = Url::parse(&pds).map_err(|failure| {
        CliFailure::Identity(
            IdentityFailure::new(
                IdentityFailureKind::InvalidSyntax,
                "select_environment",
                &pds,
                "pds-endpoint",
                "invalid endpoint URL",
            )
            .with_source(failure),
        )
    })?;
    Ok(select(&endpoint))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_hosts_select_both_development_environments() {
        for origin in [
            "http://localhost:2583",
            "http://pds.localhost",
            "http://127.0.0.1",
            "http://[::1]",
        ] {
            assert_eq!(
                select(&Url::parse(origin).unwrap()),
                (
                    ResolutionEnvironment::Development,
                    OAuthNetwork::Development
                )
            );
        }
        for origin in [
            "https://bsky.social",
            "http://127.0.0.2",
            "https://localhost.example.com",
        ] {
            assert_eq!(
                select(&Url::parse(origin).unwrap()),
                (ResolutionEnvironment::Public, OAuthNetwork::Public)
            );
        }
    }
}
