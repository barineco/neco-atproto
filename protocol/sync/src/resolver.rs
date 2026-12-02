use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use futures_util::future::{select, Either};
use hickory_resolver::TokioResolver;

use crate::websocket::WebSocketCancellation;

const RESOLVE_WAIT: Duration = Duration::from_secs(5);
const STOP_CHECK_INTERVAL: Duration = Duration::from_millis(25);

#[cfg(test)]
pub(crate) fn resolve_addresses(
    host: &str,
    port: u16,
    cancellation: &WebSocketCancellation,
) -> io::Result<Option<Vec<SocketAddr>>> {
    resolve_addresses_budget(host, port, cancellation, RESOLVE_WAIT, None)
}

pub(crate) fn resolve_addresses_budget(
    host: &str,
    port: u16,
    cancellation: &WebSocketCancellation,
    budget: Duration,
    absolute_deadline: Option<Instant>,
) -> io::Result<Option<Vec<SocketAddr>>> {
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    let bounded_deadline = Instant::now() + budget.min(RESOLVE_WAIT);
    let deadline =
        absolute_deadline.map_or(bounded_deadline, |absolute| absolute.min(bounded_deadline));
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "DNS resolution deadline exceeded",
        ));
    }
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(Some(vec![SocketAddr::new(address, port)]));
    }
    let resolver = TokioResolver::builder_tokio()
        .map_err(io::Error::other)?
        .build();
    resolve_until(host, port, cancellation, resolver, deadline)
}

#[cfg(test)]
fn resolve_with(
    host: &str,
    port: u16,
    cancellation: &WebSocketCancellation,
    resolver: TokioResolver,
    budget: Duration,
) -> io::Result<Option<Vec<SocketAddr>>> {
    resolve_until(host, port, cancellation, resolver, Instant::now() + budget)
}

fn resolve_until(
    host: &str,
    port: u16,
    cancellation: &WebSocketCancellation,
    resolver: TokioResolver,
    deadline: Instant,
) -> io::Result<Option<Vec<SocketAddr>>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut lookup = std::pin::pin!(resolver.lookup_ip(host));
        loop {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "DNS resolution timed out",
                ));
            }
            let tick = std::pin::pin!(tokio::time::sleep(STOP_CHECK_INTERVAL.min(remaining)));
            match select(lookup.as_mut(), tick).await {
                Either::Left((result, _)) => {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    let addresses = result
                        .map_err(io::Error::other)?
                        .iter()
                        .map(|address| SocketAddr::new(address, port))
                        .collect();
                    return Ok(Some(addresses));
                }
                Either::Right(_) => {}
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::{
        config::{LookupIpStrategy, NameServerConfig, ResolverConfig},
        name_server::TokioConnectionProvider,
        proto::xfer::Protocol,
    };
    use std::{net::UdpSocket, sync::mpsc, thread};

    fn sink_resolver() -> (UdpSocket, TokioResolver) {
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut configuration = ResolverConfig::new();
        configuration.add_name_server(NameServerConfig::new(
            sink.local_addr().unwrap(),
            Protocol::Udp,
        ));
        let mut builder =
            TokioResolver::builder_with_config(configuration, TokioConnectionProvider::default());
        builder.options_mut().ip_strategy = LookupIpStrategy::Ipv4Only;
        builder.options_mut().attempts = 1;
        builder.options_mut().timeout = Duration::from_secs(3);
        (sink, builder.build())
    }

    #[test]
    fn in_progress_dns_cancellation_drops_query_socket_before_return() {
        for _ in 0..8 {
            let (sink, resolver) = sink_resolver();
            let cancellation = WebSocketCancellation::default();
            let requested = cancellation.clone();
            let (completed, result) = mpsc::channel();
            let worker = thread::spawn(move || {
                completed
                    .send(resolve_with(
                        "pending.example.",
                        443,
                        &requested,
                        resolver,
                        Duration::from_secs(3),
                    ))
                    .unwrap();
            });
            let mut query = [0; 2048];
            let (_, source) = sink.recv_from(&mut query).unwrap();
            let started = Instant::now();
            cancellation.cancel();
            assert!(matches!(
                result.recv_timeout(Duration::from_millis(750)),
                Ok(Ok(None))
            ));
            worker.join().unwrap();
            assert!(started.elapsed() < Duration::from_millis(750));
            let reclaimed =
                UdpSocket::bind(source).expect("cancelled resolver retained its DNS socket");
            drop(reclaimed);
        }
    }

    #[test]
    fn dns_deadline_drops_pending_query_socket_before_return() {
        let (sink, resolver) = sink_resolver();
        let cancellation = WebSocketCancellation::default();
        let (completed, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let started = Instant::now();
            let resolution = resolve_with(
                "pending.example.",
                443,
                &cancellation,
                resolver,
                Duration::from_millis(150),
            );
            completed.send((resolution, started.elapsed())).unwrap();
        });
        let mut query = [0; 2048];
        let (_, source) = sink.recv_from(&mut query).unwrap();
        let (resolution, elapsed) = result.recv_timeout(Duration::from_millis(750)).unwrap();
        assert_eq!(resolution.unwrap_err().kind(), io::ErrorKind::TimedOut);
        worker.join().unwrap();
        assert!(elapsed >= Duration::from_millis(150));
        assert!(elapsed < Duration::from_millis(750));
        let reclaimed =
            UdpSocket::bind(source).expect("timed-out resolver retained its DNS socket");
        drop(reclaimed);
    }

    #[test]
    fn stopped_resolution_returns_before_initializing_dns() {
        let cancellation = WebSocketCancellation::default();
        cancellation.cancel();
        assert_eq!(
            resolve_addresses("pending.example.", 443, &cancellation).unwrap(),
            None
        );
    }
}
