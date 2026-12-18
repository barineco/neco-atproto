use crate::decode::split_frame;
use crate::error::{SyncError, WebSocketCondition, WebSocketFailure, WebSocketPhase};
use crate::stream::FrameSource;
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tungstenite::{client::client_with_config, client::IntoClientRequest, Message, WebSocket};

const CONNECT_WAIT: Duration = Duration::from_millis(250);
const HANDSHAKE_WAIT: Duration = Duration::from_secs(5);
const READ_WAIT: Duration = Duration::from_millis(100);

#[derive(Clone, Default)]
pub struct WebSocketCancellation {
    state: Arc<CancellationState>,
}
#[derive(Default)]
struct CancellationState {
    stopped: AtomicBool,
    connection_owned: AtomicBool,
    socket: Mutex<Option<TcpStream>>,
}
impl WebSocketCancellation {
    pub fn cancel(&self) {
        self.state.stopped.store(true, Ordering::Release);
        if let Some(socket) = self
            .state
            .socket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
    pub fn is_cancelled(&self) -> bool {
        self.state.stopped.load(Ordering::Acquire)
    }
    fn claim(&self, endpoint: &str, deadline: Option<Instant>) -> Result<bool, WebSocketFailure> {
        if self.is_cancelled() {
            return Ok(false);
        }
        if self.state.connection_owned.swap(true, Ordering::AcqRel) {
            return Err(WebSocketFailure::new(
                endpoint,
                WebSocketPhase::Connect,
                WebSocketCondition::AlreadyOwned,
                deadline,
            ));
        }
        Ok(true)
    }
    fn register(&self, socket: &TcpStream) -> io::Result<bool> {
        let mut active = self.state.socket.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_cancelled() {
            return Ok(false);
        }
        if active.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "connection already owned",
            ));
        }
        *active = Some(socket.try_clone()?);
        Ok(true)
    }
    fn release(&self) {
        if let Some(socket) = self
            .state
            .socket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = socket.shutdown(Shutdown::Both);
        }
        self.state.connection_owned.store(false, Ordering::Release);
    }
}
#[derive(Clone)]
pub struct WebSocketControl {
    cancellation: WebSocketCancellation,
    deadline: Option<Instant>,
}
impl WebSocketControl {
    pub fn new(cancellation: WebSocketCancellation, deadline: Option<Instant>) -> Self {
        Self {
            cancellation,
            deadline,
        }
    }
    pub fn cancellation(&self) -> WebSocketCancellation {
        self.cancellation.clone()
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }
    fn expired(&self) -> bool {
        self.deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
    }
    fn check(&self) -> io::Result<()> {
        if self.cancellation.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "connection cancelled",
            ));
        }
        if self.expired() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "absolute deadline exceeded",
            ));
        }
        Ok(())
    }
    fn budget(&self, quantum: Duration) -> io::Result<Duration> {
        self.check()?;
        Ok(self
            .deadline
            .map_or(quantum, |d| {
                d.saturating_duration_since(Instant::now()).min(quantum)
            })
            .max(Duration::from_nanos(1)))
    }
}
impl Default for WebSocketControl {
    fn default() -> Self {
        Self::new(WebSocketCancellation::default(), None)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RawWebSocketEnd {
    Cancelled,
    Closed,
    LocalClosed,
    PeerClosed { code: Option<u16>, reason: String },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RawWebSocketReceive {
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    WaitElapsed,
    End(RawWebSocketEnd),
}

struct ControlledTcpStream {
    inner: TcpStream,
    control: WebSocketControl,
    phase: WebSocketPhase,
}
impl ControlledTcpStream {
    fn quantum(&self) -> Duration {
        if matches!(self.phase, WebSocketPhase::Tls | WebSocketPhase::Upgrade) {
            HANDSHAKE_WAIT
        } else {
            READ_WAIT
        }
    }
    fn before(&self) -> io::Result<()> {
        let budget = self.control.budget(self.quantum())?;
        self.inner.set_read_timeout(Some(budget))?;
        self.inner.set_write_timeout(Some(budget))
    }
    fn after<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if let Err(control) = self.control.check() {
            return match result {
                Err(original) => Err(io::Error::new(control.kind(), original)),
                Ok(_) => Err(control),
            };
        }
        result.map_err(|original| {
            if matches!(self.phase, WebSocketPhase::Tls | WebSocketPhase::Upgrade)
                && original.kind() == io::ErrorKind::WouldBlock
            {
                io::Error::new(io::ErrorKind::TimedOut, original)
            } else {
                original
            }
        })
    }
}
impl Read for ControlledTcpStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.before()?;
        let result = self.inner.read(bytes);
        self.after(result)
    }
}
impl Write for ControlledTcpStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.before()?;
        let result = self.inner.write(bytes);
        self.after(result)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.before()?;
        let result = self.inner.flush();
        self.after(result)
    }
}
fn tls_configuration() -> Result<Arc<rustls::ClientConfig>, rustls::Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Ok(Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth(),
    ))
}
enum ClientTransport {
    Plain(ControlledTcpStream),
    Rustls(Box<rustls::StreamOwned<rustls::ClientConnection, ControlledTcpStream>>),
}
impl Read for ClientTransport {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(bytes),
            Self::Rustls(stream) => stream.read(bytes),
        }
    }
}
impl Write for ClientTransport {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(bytes),
            Self::Rustls(stream) => stream.write(bytes),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            Self::Rustls(stream) => stream.flush(),
        }
    }
}
fn controlled(stream: &mut ClientTransport) -> &mut ControlledTcpStream {
    match stream {
        ClientTransport::Plain(stream) => stream,
        ClientTransport::Rustls(stream) => &mut stream.sock,
    }
}

pub struct WebSocketFrameSource {
    socket: Option<WebSocket<ClientTransport>>,
    control: WebSocketControl,
    endpoint: String,
    end: Option<RawWebSocketEnd>,
}
impl WebSocketFrameSource {
    pub fn connect(url: &str) -> Result<Self, SyncError> {
        Self::connect_cancellable(url, WebSocketCancellation::default())?
            .ok_or_else(|| SyncError::WebSocketError("connection cancelled".into()))
    }
    pub fn connect_cancellable(
        url: &str,
        cancellation: WebSocketCancellation,
    ) -> Result<Option<Self>, SyncError> {
        Self::connect_raw(url, WebSocketControl::new(cancellation, None))
            .map_err(WebSocketFailure::legacy)
    }
    pub fn connect_raw(
        url: &str,
        control: WebSocketControl,
    ) -> Result<Option<Self>, WebSocketFailure> {
        if !control.cancellation.claim(url, control.deadline)? {
            return Ok(None);
        }
        let result = Self::open_raw_with_resolver(
            url,
            control.clone(),
            |host, port, cancellation, budget| {
                crate::resolver::resolve_addresses_budget(
                    host,
                    port,
                    cancellation,
                    budget,
                    control.deadline,
                )
            },
        );
        if control.cancellation.is_cancelled() {
            control.cancellation.release();
            return Ok(None);
        }
        if !matches!(result, Ok(Some(_))) {
            control.cancellation.release();
        }
        result
    }
    fn open_raw_with_resolver(
        url: &str,
        control: WebSocketControl,
        resolve: impl FnOnce(
            &str,
            u16,
            &WebSocketCancellation,
            Duration,
        ) -> io::Result<Option<Vec<SocketAddr>>>,
    ) -> Result<Option<Self>, WebSocketFailure> {
        if control.cancellation.is_cancelled() {
            return Ok(None);
        }
        let budget = control.budget(HANDSHAKE_WAIT).map_err(|cause| {
            WebSocketFailure::io(
                url,
                WebSocketPhase::Resolution,
                cause,
                control.deadline,
                control.expired(),
            )
        })?;
        let request = url.into_client_request().map_err(|cause| {
            WebSocketFailure::websocket(
                url,
                WebSocketPhase::Upgrade,
                cause,
                control.deadline,
                control.expired(),
            )
        })?;
        if !matches!(request.uri().scheme_str(), Some("ws" | "wss")) {
            return Err(WebSocketFailure::new(
                url,
                WebSocketPhase::Upgrade,
                WebSocketCondition::Endpoint,
                control.deadline,
            ));
        }
        let host = request
            .uri()
            .host()
            .ok_or_else(|| {
                WebSocketFailure::new(
                    url,
                    WebSocketPhase::Resolution,
                    WebSocketCondition::Endpoint,
                    control.deadline,
                )
            })?
            .trim_start_matches('[')
            .trim_end_matches(']');
        let port =
            request
                .uri()
                .port_u16()
                .unwrap_or(if request.uri().scheme_str() == Some("wss") {
                    443
                } else {
                    80
                });
        let Some(addresses) =
            resolve(host, port, &control.cancellation, budget).map_err(|cause| {
                WebSocketFailure::io(
                    url,
                    WebSocketPhase::Resolution,
                    cause,
                    control.deadline,
                    control.expired(),
                )
            })?
        else {
            return Ok(None);
        };
        if control.cancellation.is_cancelled() {
            return Ok(None);
        }
        control.check().map_err(|cause| {
            WebSocketFailure::io(
                url,
                WebSocketPhase::Resolution,
                cause,
                control.deadline,
                control.expired(),
            )
        })?;
        let mut last = WebSocketFailure::new(
            url,
            WebSocketPhase::Connect,
            WebSocketCondition::NoAddresses,
            control.deadline,
        );
        for address in addresses {
            if control.cancellation.is_cancelled() {
                return Ok(None);
            }
            let budget = control.budget(CONNECT_WAIT).map_err(|cause| {
                WebSocketFailure::io(
                    url,
                    WebSocketPhase::Connect,
                    cause,
                    control.deadline,
                    control.expired(),
                )
            })?;
            let stream = match TcpStream::connect_timeout(&address, budget) {
                Ok(stream) => stream,
                Err(cause) => {
                    last = WebSocketFailure::io(
                        url,
                        WebSocketPhase::Connect,
                        cause,
                        control.deadline,
                        control.expired(),
                    );
                    if control.expired() {
                        return Err(last);
                    }
                    continue;
                }
            };
            if !control.cancellation.register(&stream).map_err(|cause| {
                WebSocketFailure::io(
                    url,
                    WebSocketPhase::Connect,
                    cause,
                    control.deadline,
                    control.expired(),
                )
            })? {
                return Ok(None);
            }
            control.check().map_err(|cause| {
                WebSocketFailure::io(
                    url,
                    WebSocketPhase::Connect,
                    cause,
                    control.deadline,
                    control.expired(),
                )
            })?;
            let stream = ControlledTcpStream {
                inner: stream,
                control: control.clone(),
                phase: WebSocketPhase::Tls,
            };
            let mut stream = if request.uri().scheme_str() == Some("wss") {
                let config = tls_configuration()
                    .map_err(|cause| WebSocketFailure::tls(url, cause, control.deadline))?;
                let name = rustls::pki_types::ServerName::try_from(host.to_owned())
                    .map_err(|cause| WebSocketFailure::server_name(url, cause, control.deadline))?;
                let connection = rustls::ClientConnection::new(config, name)
                    .map_err(|cause| WebSocketFailure::tls(url, cause, control.deadline))?;
                let mut tls = rustls::StreamOwned::new(connection, stream);
                while tls.conn.is_handshaking() {
                    tls.conn.complete_io(&mut tls.sock).map_err(|cause| {
                        WebSocketFailure::io(
                            url,
                            WebSocketPhase::Tls,
                            cause,
                            control.deadline,
                            control.expired(),
                        )
                    })?;
                    tls.sock.control.check().map_err(|cause| {
                        WebSocketFailure::io(
                            url,
                            WebSocketPhase::Tls,
                            cause,
                            control.deadline,
                            control.expired(),
                        )
                    })?;
                }
                ClientTransport::Rustls(Box::new(tls))
            } else {
                ClientTransport::Plain(stream)
            };
            controlled(&mut stream).phase = WebSocketPhase::Upgrade;
            let (mut socket, _) = match client_with_config(request, stream, None) {
                Ok(result) => result,
                Err(tungstenite::HandshakeError::Failure(cause)) => {
                    return Err(WebSocketFailure::websocket(
                        url,
                        WebSocketPhase::Upgrade,
                        cause,
                        control.deadline,
                        control.expired(),
                    ))
                }
                Err(tungstenite::HandshakeError::Interrupted(_)) => {
                    return Err(WebSocketFailure::new(
                        url,
                        WebSocketPhase::Upgrade,
                        WebSocketCondition::Timeout,
                        control.deadline,
                    ))
                }
            };
            control.check().map_err(|cause| {
                WebSocketFailure::io(
                    url,
                    WebSocketPhase::Upgrade,
                    cause,
                    control.deadline,
                    control.expired(),
                )
            })?;
            controlled(socket.get_mut()).phase = WebSocketPhase::Read;
            return Ok(Some(Self {
                socket: Some(socket),
                control,
                endpoint: url.into(),
                end: None,
            }));
        }
        Err(last)
    }
    #[cfg(test)]
    fn open_with_resolver(
        url: &str,
        cancellation: WebSocketCancellation,
        resolve: impl FnOnce(&str, u16, &WebSocketCancellation) -> io::Result<Option<Vec<SocketAddr>>>,
    ) -> Result<Option<Self>, SyncError> {
        Self::open_raw_with_resolver(
            url,
            WebSocketControl::new(cancellation, None),
            |host, port, cancellation, _| resolve(host, port, cancellation),
        )
        .map_err(WebSocketFailure::legacy)
    }
    fn settle(&mut self, end: RawWebSocketEnd) -> RawWebSocketEnd {
        self.socket.take();
        self.control.cancellation.release();
        self.end = Some(end.clone());
        end
    }
    pub fn shutdown_local(&mut self) {
        if self.end.is_none() {
            self.settle(RawWebSocketEnd::Closed);
        }
    }
    fn io_failure(&mut self, phase: WebSocketPhase, cause: io::Error) -> WebSocketFailure {
        let failure = WebSocketFailure::io(
            &self.endpoint,
            phase,
            cause,
            self.control.deadline,
            self.control.expired(),
        );
        self.settle(RawWebSocketEnd::Closed);
        failure
    }
    fn socket_failure(
        &mut self,
        phase: WebSocketPhase,
        cause: tungstenite::Error,
    ) -> WebSocketFailure {
        let failure = WebSocketFailure::websocket(
            &self.endpoint,
            phase,
            cause,
            self.control.deadline,
            self.control.expired(),
        );
        self.settle(RawWebSocketEnd::Closed);
        failure
    }
    fn flush_control(&mut self, phase: WebSocketPhase) -> Result<(), WebSocketFailure> {
        if let Err(cause) = self.control.check() {
            return Err(self.io_failure(phase, cause));
        }
        let Some(socket) = self.socket.as_mut() else {
            return Err(self.io_failure(
                phase,
                io::Error::new(io::ErrorKind::NotConnected, "websocket closed"),
            ));
        };
        controlled(socket.get_mut()).phase = phase;
        let result = socket.flush();
        if let Err(cause) = result {
            return Err(self.socket_failure(phase, cause));
        }
        if let Err(cause) = self.control.check() {
            return Err(self.io_failure(phase, cause));
        }
        Ok(())
    }
    pub fn receive_raw(&mut self) -> Result<RawWebSocketReceive, WebSocketFailure> {
        if let Some(end) = &self.end {
            return Ok(RawWebSocketReceive::End(end.clone()));
        }
        if self.control.cancellation.is_cancelled() {
            return Ok(RawWebSocketReceive::End(
                self.settle(RawWebSocketEnd::Cancelled),
            ));
        }
        if let Err(cause) = self.control.check() {
            return Err(self.io_failure(WebSocketPhase::Read, cause));
        }
        let Some(socket) = self.socket.as_mut() else {
            return Ok(RawWebSocketReceive::End(
                self.settle(RawWebSocketEnd::Closed),
            ));
        };
        controlled(socket.get_mut()).phase = WebSocketPhase::Read;
        let result = socket.read();
        self.receive_result(result)
    }
    fn receive_result(
        &mut self,
        result: Result<Message, tungstenite::Error>,
    ) -> Result<RawWebSocketReceive, WebSocketFailure> {
        if self.control.cancellation.is_cancelled() {
            return Ok(RawWebSocketReceive::End(
                self.settle(RawWebSocketEnd::Cancelled),
            ));
        }
        if let Err(cause) = self.control.check() {
            return match result {
                Err(original) => Err(self.socket_failure(WebSocketPhase::Read, original)),
                Ok(_) => Err(self.io_failure(WebSocketPhase::Read, cause)),
            };
        }
        match result {
            Ok(Message::Binary(bytes)) => Ok(RawWebSocketReceive::Binary(bytes)),
            Ok(Message::Ping(bytes)) => {
                self.flush_control(WebSocketPhase::Write)?;
                Ok(RawWebSocketReceive::Ping(bytes))
            }
            Ok(Message::Pong(bytes)) => Ok(RawWebSocketReceive::Pong(bytes)),
            Ok(Message::Close(close)) => {
                let end = RawWebSocketEnd::PeerClosed {
                    code: close.as_ref().map(|close| close.code.into()),
                    reason: close
                        .map(|close| close.reason.into_owned())
                        .unwrap_or_default(),
                };
                self.flush_control(WebSocketPhase::Close)?;
                Ok(RawWebSocketReceive::End(self.settle(end)))
            }
            Ok(Message::Text(_)) => {
                let failure = WebSocketFailure::new(
                    &self.endpoint,
                    WebSocketPhase::Read,
                    WebSocketCondition::UnsupportedTextFrame,
                    self.control.deadline,
                );
                self.settle(RawWebSocketEnd::Closed);
                Err(failure)
            }
            Ok(_) => {
                let failure = WebSocketFailure::new(
                    &self.endpoint,
                    WebSocketPhase::Read,
                    WebSocketCondition::UnexpectedMessage,
                    self.control.deadline,
                );
                self.settle(RawWebSocketEnd::Closed);
                Err(failure)
            }
            Err(tungstenite::Error::Io(cause))
                if matches!(
                    cause.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(RawWebSocketReceive::WaitElapsed)
            }
            Err(tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed) => Ok(
                RawWebSocketReceive::End(self.settle(RawWebSocketEnd::Closed)),
            ),
            Err(cause) => Err(self.socket_failure(WebSocketPhase::Read, cause)),
        }
    }
    pub fn close_raw(&mut self) -> Result<RawWebSocketEnd, WebSocketFailure> {
        if let Some(end) = &self.end {
            return Ok(end.clone());
        }
        if self.control.cancellation.is_cancelled() {
            return Ok(self.settle(RawWebSocketEnd::Cancelled));
        }
        if let Err(cause) = self.control.check() {
            return Err(self.io_failure(WebSocketPhase::Close, cause));
        }
        let Some(socket) = self.socket.as_mut() else {
            return Ok(self.settle(RawWebSocketEnd::Closed));
        };
        controlled(socket.get_mut()).phase = WebSocketPhase::Close;
        let result = socket.close(Some(tungstenite::protocol::CloseFrame {
            code: tungstenite::protocol::frame::coding::CloseCode::Normal,
            reason: "".into(),
        }));
        if let Err(cause) = result {
            return Err(self.socket_failure(WebSocketPhase::Close, cause));
        }
        self.flush_control(WebSocketPhase::Close)?;
        Ok(self.settle(RawWebSocketEnd::LocalClosed))
    }
}
impl Drop for WebSocketFrameSource {
    fn drop(&mut self) {
        if self.socket.take().is_some() {
            self.control.cancellation.release();
        }
    }
}
impl FrameSource for WebSocketFrameSource {
    fn next_frame(&mut self) -> Result<Option<crate::decode::RawFrame>, SyncError> {
        loop {
            match self.receive_raw().map_err(WebSocketFailure::legacy)? {
                RawWebSocketReceive::Binary(bytes) => return split_frame(&bytes).map(Some),
                RawWebSocketReceive::End(_) => return Ok(None),
                _ => {}
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpListener,
        sync::mpsc,
        thread,
        time::Instant,
    };

    #[test]
    fn second_connection_cannot_replace_active_cancellation_ownership() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut peer = tungstenite::accept(stream).unwrap();
            peer.read().is_err()
        });
        let cancellation = WebSocketCancellation::default();
        let mut source = WebSocketFrameSource::connect_cancellable(&url, cancellation.clone())
            .unwrap()
            .unwrap();
        let duplicate =
            WebSocketFrameSource::connect_cancellable("ws://unused.test", cancellation.clone());
        assert!(matches!(duplicate, Err(SyncError::WebSocketError(_))));
        assert!(cancellation.state.socket.lock().unwrap().is_some());
        cancellation.cancel();
        assert!(matches!(source.next_frame(), Ok(None)));
        drop(source);
        assert!(server.join().unwrap());
        assert!(cancellation.state.socket.lock().unwrap().is_none());
    }

    #[test]
    fn stop_before_resolution_skips_resolver() {
        let cancellation = WebSocketCancellation::default();
        cancellation.cancel();
        let result = WebSocketFrameSource::open_with_resolver(
            "ws://resolve.test/xrpc/com.atproto.sync.subscribeRepos",
            cancellation,
            |_, _, _| panic!("cancelled connection invoked DNS resolution"),
        );
        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn stop_after_resolution_skips_tcp_connection() {
        let cancellation = WebSocketCancellation::default();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let result = WebSocketFrameSource::open_with_resolver(
            "ws://resolve.test/xrpc/com.atproto.sync.subscribeRepos",
            cancellation.clone(),
            |_, _, _| {
                cancellation.cancel();
                Ok(Some(vec![listener.local_addr().unwrap()]))
            },
        );
        assert!(matches!(result, Ok(None)));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn cancellation_shutdown_unblocks_tls_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("wss://{}", listener.local_addr().unwrap());
        let cancellation = WebSocketCancellation::default();
        let worker_cancellation = cancellation.clone();
        let worker = thread::spawn(move || {
            WebSocketFrameSource::connect_cancellable(&url, worker_cancellation)
        });
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte).unwrap(), 1);
        assert_eq!(byte[0], 22);
        let started = Instant::now();
        cancellation.cancel();
        assert!(matches!(worker.join().unwrap(), Ok(None)));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(cancellation.state.socket.lock().unwrap().is_none());
        let mut remaining = Vec::new();
        peer.read_to_end(&mut remaining).unwrap();
    }

    #[test]
    fn read_timeouts_preserve_partial_websocket_frame() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut peer = tungstenite::accept(stream).unwrap();
            let payload = b"\xa2\x62op\x01\x61t\x65#info\xa1\x64name\x64test";
            peer.get_mut()
                .write_all(&[0x82, payload.len() as u8])
                .unwrap();
            peer.get_mut().write_all(&payload[..3]).unwrap();
            thread::sleep(READ_WAIT * 3);
            peer.get_mut().write_all(&payload[3..]).unwrap();
        });
        let mut source = WebSocketFrameSource::connect(&url).unwrap();
        let frame = source.next_frame().unwrap().unwrap();
        assert!(matches!(
            crate::decode::SyncEvent::decode(frame),
            Ok(crate::decode::SyncEvent::Info(_))
        ));
        server.join().unwrap();
    }

    #[test]
    fn cancellation_shutdown_unblocks_handshake_and_releases_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let cancellation = WebSocketCancellation::default();
        let worker_cancellation = cancellation.clone();
        let worker = thread::spawn(move || {
            WebSocketFrameSource::connect_cancellable(&url, worker_cancellation)
        });
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut byte = [0];
        assert_eq!(peer.read(&mut byte).unwrap(), 1);
        let started = Instant::now();
        cancellation.cancel();
        assert!(matches!(worker.join().unwrap(), Ok(None)));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(cancellation.state.socket.lock().unwrap().is_none());
        let mut remaining = Vec::new();
        peer.read_to_end(&mut remaining).unwrap();
    }

    #[test]
    fn idle_read_timeouts_preserve_connection_until_cancellation() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut peer = tungstenite::accept(stream).unwrap();
            peer.read().is_err()
        });
        let cancellation = WebSocketCancellation::default();
        let mut source = WebSocketFrameSource::connect_cancellable(&url, cancellation.clone())
            .unwrap()
            .unwrap();
        let (completed, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let event = source.next_frame();
            completed.send(event).unwrap();
        });
        assert!(matches!(
            result.recv_timeout(READ_WAIT * 3),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        let started = Instant::now();
        cancellation.cancel();
        assert!(matches!(
            result.recv_timeout(Duration::from_secs(1)),
            Ok(Ok(None))
        ));
        worker.join().unwrap();
        assert!(server.join().unwrap());
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(cancellation.state.socket.lock().unwrap().is_none());
    }

    #[test]
    fn absolute_deadline_bounds_slow_progress_in_tls_and_upgrade_each_io() {
        for tls in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!(
                "{}://{}",
                if tls { "wss" } else { "ws" },
                listener.local_addr().unwrap()
            );
            let cancellation = WebSocketCancellation::default();
            let (keepalive, schedule) = mpsc::channel::<()>();
            let peer = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut received = [0; 4096];
                assert!(stream.read(&mut received).unwrap() > 0);
                if tls {
                    stream.write_all(&[22, 3, 3, 0, 64]).unwrap();
                }
                let mut progress = 0;
                for byte in if tls {
                    b"\x02\x00\x00\x40\x03\x03\x00\x00\x00\x00".as_slice()
                } else {
                    b"HTTP/1.1 101 Switching Protocols\r\n".as_slice()
                } {
                    assert!(matches!(
                        schedule.recv_timeout(Duration::from_millis(20)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ));
                    if stream.write_all(&[*byte]).is_err() {
                        break;
                    }
                    progress += 1;
                }
                let mut remaining = Vec::new();
                let result = stream.read_to_end(&mut remaining);
                assert!(
                    result.is_ok() || result.unwrap_err().kind() == io::ErrorKind::ConnectionReset
                );
                progress
            });
            let started = Instant::now();
            let result = WebSocketFrameSource::connect_raw(
                &url,
                WebSocketControl::new(
                    cancellation.clone(),
                    Some(started + Duration::from_millis(150)),
                ),
            );
            let Err(failure) = result else {
                panic!("slow progress exceeded deadline without failure")
            };
            assert_eq!(failure.condition, WebSocketCondition::DeadlineExceeded);
            assert_eq!(
                failure.phase,
                if tls {
                    WebSocketPhase::Tls
                } else {
                    WebSocketPhase::Upgrade
                }
            );
            assert_eq!(failure.io_cause().unwrap().kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(1));
            assert!(cancellation.state.socket.lock().unwrap().is_none());
            assert!(!cancellation.state.connection_owned.load(Ordering::Acquire));
            assert!(peer.join().unwrap() >= 2);
            drop(keepalive);
        }
    }

    #[test]
    fn read_write_cancel_uses_terminal_abort_not_rustls_retried_interrupted() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let cancellation = WebSocketCancellation::default();
        let mut controlled = ControlledTcpStream {
            inner: stream,
            control: WebSocketControl::new(cancellation.clone(), None),
            phase: WebSocketPhase::Tls,
        };
        cancellation.cancel();
        assert_eq!(
            controlled.read(&mut [0]).unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
        assert_eq!(
            controlled.write(b"secret").unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }
    #[test]
    fn owned_resolution_failure_preserves_io_code_and_safe_source_chain() {
        let result = WebSocketFrameSource::open_raw_with_resolver(
            "ws://raw-secret.example",
            WebSocketControl::default(),
            |_, _, _, _| Err(io::Error::from_raw_os_error(13)),
        );
        let Err(failure) = result else { panic!() };
        assert_eq!(failure.phase, WebSocketPhase::Resolution);
        assert_eq!(failure.io_cause().unwrap().raw_os_error(), Some(13));
        assert!(failure.raw_cause().is_some());
        assert!(!format!(
            "{failure:?} {failure} {:?}",
            std::error::Error::source(&failure)
        )
        .contains("raw-secret"));
        let result = WebSocketFrameSource::open_raw_with_resolver(
            "ws://empty.example",
            WebSocketControl::default(),
            |_, _, _, _| Ok(Some(vec![])),
        );
        let Err(failure) = result else { panic!() };
        assert_eq!(failure.condition, WebSocketCondition::NoAddresses);
        let result = WebSocketFrameSource::open_raw_with_resolver(
            "http://scheme.example",
            WebSocketControl::default(),
            |_, _, _, _| panic!("invalid raw scheme invoked resolution"),
        );
        let Err(failure) = result else { panic!() };
        assert_eq!(failure.condition, WebSocketCondition::Endpoint);
    }

    #[test]
    fn expired_close_releases_owner_and_repeated_close_has_stable_end() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let peer = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            assert!(socket.read().is_err());
        });
        let cancellation = WebSocketCancellation::default();
        let mut source = WebSocketFrameSource::connect_raw(
            &url,
            WebSocketControl::new(cancellation.clone(), None),
        )
        .unwrap()
        .unwrap();
        source.control.deadline = Some(Instant::now());
        let failure = source.close_raw().unwrap_err();
        assert_eq!(failure.phase, WebSocketPhase::Close);
        assert_eq!(failure.condition, WebSocketCondition::DeadlineExceeded);
        assert_eq!(source.close_raw().unwrap(), RawWebSocketEnd::Closed);
        assert!(cancellation.state.socket.lock().unwrap().is_none());
        peer.join().unwrap();
    }
    #[test]
    fn malformed_tls_record_retains_original_structured_rustls_cause() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("wss://{}", listener.local_addr().unwrap());
        let peer = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut bytes = [0; 4096];
            assert!(stream.read(&mut bytes).unwrap() > 0);
            stream.write_all(&[0, 3, 3, 0, 0]).unwrap();
            let mut remaining = Vec::new();
            let _ = stream.read_to_end(&mut remaining);
        });
        let cancellation = WebSocketCancellation::default();
        let Err(failure) = WebSocketFrameSource::connect_raw(
            &url,
            WebSocketControl::new(
                cancellation.clone(),
                Some(Instant::now() + Duration::from_secs(1)),
            ),
        ) else {
            panic!()
        };
        assert_eq!(failure.phase, WebSocketPhase::Tls);
        assert_eq!(failure.condition, WebSocketCondition::Tls);
        assert!(failure
            .io_cause()
            .unwrap()
            .get_ref()
            .unwrap()
            .is::<rustls::Error>());
        assert!(failure.raw_cause().is_some());
        assert!(cancellation.state.socket.lock().unwrap().is_none());
        peer.join().unwrap();
    }
    #[test]
    fn settled_owner_drop_cannot_release_a_later_legacy_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let (send, receive) = mpsc::channel();
        let peer = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut first = tungstenite::accept(stream).unwrap();
            assert!(matches!(first.read().unwrap(), Message::Close(_)));
            drop(first);
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut second = tungstenite::accept(stream).unwrap();
            receive.recv_timeout(Duration::from_secs(2)).unwrap();
            second
                .send(Message::Binary(b"retained-owner".to_vec()))
                .unwrap();
            assert!(second.read().is_err());
        });
        let control = WebSocketControl::default();
        let mut first = WebSocketFrameSource::connect_raw(&url, control.clone())
            .unwrap()
            .unwrap();
        assert_eq!(first.close_raw().unwrap(), RawWebSocketEnd::LocalClosed);
        let mut second = WebSocketFrameSource::connect_raw(&url, control)
            .unwrap()
            .unwrap();
        drop(first);
        send.send(()).unwrap();
        assert_eq!(
            second.receive_raw().unwrap(),
            RawWebSocketReceive::Binary(b"retained-owner".to_vec())
        );
        drop(second);
        peer.join().unwrap();
    }
    #[test]
    fn terminal_control_and_handshake_timeout_preserve_original_io_evidence() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let mut controlled = ControlledTcpStream {
            inner: stream,
            control: WebSocketControl::default(),
            phase: WebSocketPhase::Upgrade,
        };
        let quantum = controlled
            .after::<()>(Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "original-io-secret",
            )))
            .unwrap_err();
        assert_eq!(quantum.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            quantum
                .get_ref()
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        controlled.control.deadline = Some(Instant::now());
        let deadline = controlled
            .after::<()>(Err(io::Error::from_raw_os_error(13)))
            .unwrap_err();
        let failure = WebSocketFailure::io(
            "ws://secret.example",
            WebSocketPhase::Upgrade,
            deadline,
            controlled.control.deadline,
            true,
        );
        assert_eq!(failure.condition, WebSocketCondition::DeadlineExceeded);
        assert_eq!(failure.io_cause().unwrap().kind(), io::ErrorKind::TimedOut);
        assert_eq!(failure.raw_os_error(), Some(13));
        assert!(failure
            .io_cause()
            .unwrap()
            .get_ref()
            .unwrap()
            .downcast_ref::<io::Error>()
            .is_some());
        assert!(!format!(
            "{failure:?} {failure} {:?}",
            std::error::Error::source(&failure)
        )
        .contains("secret"));
    }
    #[test]
    fn public_receive_deadline_retains_kernel_io_error_after_postcheck() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let peer = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut peer = tungstenite::accept(stream).unwrap();
            assert!(peer.read().is_err());
        });
        let cancellation = WebSocketCancellation::default();
        let mut source = WebSocketFrameSource::connect_raw(
            &url,
            WebSocketControl::new(
                cancellation.clone(),
                Some(Instant::now() + Duration::from_millis(350)),
            ),
        )
        .unwrap()
        .unwrap();
        let failure = loop {
            match source.receive_raw() {
                Ok(RawWebSocketReceive::WaitElapsed) => continue,
                Err(failure) => break failure,
                _ => panic!("idle peer produced a delivery"),
            }
        };
        assert_eq!(failure.phase, WebSocketPhase::Read);
        assert_eq!(failure.condition, WebSocketCondition::DeadlineExceeded);
        let mut original = failure.io_cause().unwrap();
        while let Some(nested) = original
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<io::Error>())
        {
            original = nested;
        }
        assert!(
            original.raw_os_error().is_some(),
            "public receive discarded the original kernel error: {original:?}"
        );
        assert_eq!(failure.raw_os_error(), original.raw_os_error());
        assert!(!format!(
            "{failure:?} {failure} {:?}",
            std::error::Error::source(&failure)
        )
        .contains(&url));
        assert!(cancellation.state.socket.lock().unwrap().is_none());
        peer.join().unwrap();
    }
    #[test]
    fn completed_buffered_read_after_deadline_uses_control_failure_without_original_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let peer = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut peer = tungstenite::accept(stream).unwrap();
            assert!(peer.read().is_err());
        });
        let cancellation = WebSocketCancellation::default();
        let mut source = WebSocketFrameSource::connect_raw(
            &url,
            WebSocketControl::new(cancellation.clone(), None),
        )
        .unwrap()
        .unwrap();
        source.control.deadline = Some(Instant::now());
        let failure = source
            .receive_result(Ok(Message::Binary(b"buffered-success".to_vec())))
            .unwrap_err();
        assert_eq!(failure.phase, WebSocketPhase::Read);
        assert_eq!(failure.condition, WebSocketCondition::DeadlineExceeded);
        assert_eq!(failure.raw_os_error(), None);
        assert_eq!(failure.io_cause().unwrap().kind(), io::ErrorKind::TimedOut);
        assert!(matches!(
            source.receive_raw().unwrap(),
            RawWebSocketReceive::End(RawWebSocketEnd::Closed)
        ));
        assert!(cancellation.state.socket.lock().unwrap().is_none());
        peer.join().unwrap();
    }
}
