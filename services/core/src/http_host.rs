use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::context::ServerFailure;
use neco_server_core::{
    HeaderMap, Method, Request as CoreRequest, Response as CoreResponse, StatusCode,
};
use neco_server_router::{Next as InnerNext, RoutedRequest, Router as InnerRouter};

pub mod http {
    pub use neco_server_core::{HeaderMap, Method, StatusCode};

    pub mod header {
        pub const AUTHORIZATION: &str = "authorization";
        pub const CONNECTION: &str = "connection";
        pub const CONTENT_LENGTH: &str = "content-length";
        pub const CONTENT_TYPE: &str = "content-type";
        pub const HOST: &str = "host";
        pub const SEC_WEBSOCKET_ACCEPT: &str = "sec-websocket-accept";
        pub const SEC_WEBSOCKET_KEY: &str = "sec-websocket-key";
        pub const SEC_WEBSOCKET_VERSION: &str = "sec-websocket-version";
        pub const UPGRADE: &str = "upgrade";
    }
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_REPOSITORY_IMPORT_BYTES: usize = 32 * 1024 * 1024;
const REPOSITORY_IMPORT_PATH: &str = "/xrpc/com.atproto.repo.importRepo";
static IMPORT_BODY_SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub type BodyBytes = Vec<u8>;
pub type HostBody = Vec<u8>;
pub type HostRequest = Request;

pub struct Request {
    inner: RoutedRequest,
}

impl Request {
    pub fn new(method: Method, path: impl Into<String>) -> Self {
        Self::from_core(CoreRequest::new(method, path))
    }

    pub fn from_core(request: CoreRequest) -> Self {
        Self {
            inner: RoutedRequest::new(request),
        }
    }

    fn from_routed(request: RoutedRequest) -> Self {
        Self { inner: request }
    }

    fn into_routed(self) -> RoutedRequest {
        self.inner
    }

    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.inner.request.query = Some(query.into());
        self
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.inner.request.headers.insert(name, value);
        self
    }

    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Result<Self, ServerFailure> {
        let body = body.into();
        if self.inner.request.path == REPOSITORY_IMPORT_PATH {
            let mut stream = RepositoryImportBody::create()?;
            stream
                .file
                .write_all(&body)
                .and_then(|_| stream.finish(body.len()))
                .map_err(|source| {
                    ServerFailure::new("with_body", "repository import body write")
                        .with_source(source)
                })?;
            self.inner.extensions.insert(stream);
        } else {
            self.inner.request.body = body;
        }
        Ok(self)
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.inner.request.headers
    }

    pub fn method(&self) -> &Method {
        &self.inner.request.method
    }

    pub fn path(&self) -> &str {
        &self.inner.request.path
    }

    pub fn raw_query(&self) -> Option<&str> {
        self.inner.request.query.as_deref()
    }

    pub fn extensions_mut(&mut self) -> &mut neco_server_router::Extensions {
        &mut self.inner.extensions
    }

    pub fn extensions(&self) -> &neco_server_router::Extensions {
        &self.inner.extensions
    }

    pub fn into_body(self) -> Vec<u8> {
        self.inner.request.body
    }

    pub fn take_repository_import(&mut self) -> Option<RepositoryImportBody> {
        self.inner.extensions.remove()
    }
}

pub struct RepositoryImportBody {
    file: File,
    path: PathBuf,
    len: usize,
}

impl RepositoryImportBody {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn create() -> Result<Self, ServerFailure> {
        Self::create_in(&std::env::temp_dir())
    }

    pub fn create_in(dir: &std::path::Path) -> Result<Self, ServerFailure> {
        for _ in 0..32 {
            let sequence = IMPORT_BODY_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = dir.join(format!(
                "neco-server-import-{}-{sequence}.car",
                std::process::id()
            ));
            let mut options = OpenOptions::new();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&path) {
                Ok(file) => {
                    let body = Self { file, path, len: 0 };
                    body.validate_file().map_err(|source| {
                        ServerFailure::new("create_in", "repository import body file")
                            .with_source(source)
                    })?;
                    return Ok(body);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => {
                    return Err(
                        ServerFailure::new("create_in", "repository import body file")
                            .with_source(error),
                    )
                }
            }
        }
        Err(
            ServerFailure::new("create_in", "repository import body file").with_source(
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "repository import stream file collision",
                ),
            ),
        )
    }

    fn validate_file(&self) -> io::Result<()> {
        let descriptor = self.file.metadata()?;
        let path = fs::symlink_metadata(&self.path)?;
        if !descriptor.file_type().is_file() || !path.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "repository import body is not a regular file",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if descriptor.mode() & 0o777 != 0o600
                || descriptor.dev() != path.dev()
                || descriptor.ino() != path.ino()
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "repository import body ownership changed",
                ));
            }
        }
        Ok(())
    }

    fn finish(&mut self, len: usize) -> io::Result<()> {
        self.validate_file()?;
        self.file.flush()?;
        self.file.seek(SeekFrom::Start(0))?;
        self.len = len;
        Ok(())
    }
}

impl Read for RepositoryImportBody {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.file.read(buffer)
    }
}

impl Drop for RepositoryImportBody {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub struct MiddlewareNext<S> {
    inner: InnerNext<S, HostResponse>,
    state: S,
}

impl<S> Clone for MiddlewareNext<S>
where
    S: Clone,
{
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            state: self.state.clone(),
        }
    }
}

impl<S> MiddlewareNext<S>
where
    S: Clone + Send + Sync + 'static,
{
    pub fn run(&self, request: Request) -> BoxFuture<HostResponse> {
        self.inner.run(request.into_routed(), self.state.clone())
    }
}

pub type Middleware<S> =
    Arc<dyn Fn(Request, S, MiddlewareNext<S>) -> BoxFuture<HostResponse> + Send + Sync>;

#[derive(Clone)]
enum MethodKind {
    Exact(Method),
    Any,
}

pub struct MethodRouter<S> {
    method: MethodKind,
    handler: Arc<dyn Fn(Request, S) -> BoxFuture<HostResponse> + Send + Sync>,
}

pub fn get<S, F, Fut>(handler: F) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
    F: Fn(Request, S) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = HostResponse> + Send + 'static,
{
    MethodRouter {
        method: MethodKind::Exact(Method::Get),
        handler: Arc::new(move |request, state| Box::pin(handler(request, state))),
    }
}

pub fn post<S, F, Fut>(handler: F) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
    F: Fn(Request, S) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = HostResponse> + Send + 'static,
{
    MethodRouter {
        method: MethodKind::Exact(Method::Post),
        handler: Arc::new(move |request, state| Box::pin(handler(request, state))),
    }
}

pub fn any<S, F, Fut>(handler: F) -> MethodRouter<S>
where
    S: Clone + Send + Sync + 'static,
    F: Fn(Request, S) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = HostResponse> + Send + 'static,
{
    MethodRouter {
        method: MethodKind::Any,
        handler: Arc::new(move |request, state| Box::pin(handler(request, state))),
    }
}

pub fn from_fn_with_state<M, S, F, Fut>(middleware_state: M, func: F) -> Middleware<S>
where
    M: Clone + Send + Sync + 'static,
    S: Clone + Send + Sync + 'static,
    F: Fn(M, Request, MiddlewareNext<S>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = HostResponse> + Send + 'static,
{
    Arc::new(move |request, state, next| {
        Box::pin(func(
            middleware_state.clone(),
            request,
            MiddlewareNext {
                inner: next.inner,
                state,
            },
        ))
    })
}

type BeforeRouting = Arc<dyn Fn(Request) -> Result<Request, HostResponse> + Send + Sync>;

#[derive(Clone)]
pub struct App<S = ()> {
    inner: InnerRouter<S, HostResponse>,
    before_routing: Option<BeforeRouting>,
}

impl<S> App<S>
where
    S: Clone + Send + Sync + 'static,
{
    pub fn new(state: S) -> Self {
        Self {
            inner: InnerRouter::new(state),
            before_routing: None,
        }
    }

    pub fn route(self, path: &str, method_router: MethodRouter<S>) -> Self {
        let handler = method_router.handler;
        let inner = match method_router.method {
            MethodKind::Exact(method) => self.inner.on(method, path, move |request, state| {
                let handler = handler.clone();
                async move { handler(Request::from_routed(request), state).await }
            }),
            MethodKind::Any => self.inner.any(path, move |request, state| {
                let handler = handler.clone();
                async move { handler(Request::from_routed(request), state).await }
            }),
        };
        Self {
            inner,
            before_routing: self.before_routing,
        }
    }

    pub fn merge(self, other: Self) -> Self {
        Self {
            inner: self.inner.merge(other.inner),
            before_routing: match (self.before_routing, other.before_routing) {
                (Some(first), Some(second)) => Some(Arc::new(move |request| {
                    first(request).and_then(|request| second(request))
                })),
                (first, second) => first.or(second),
            },
        }
    }

    pub fn layer(self, middleware: Middleware<S>) -> Self {
        let inner = self.inner.middleware(move |request, state, next| {
            let middleware = middleware.clone();
            async move {
                middleware(
                    Request::from_routed(request),
                    state.clone(),
                    MiddlewareNext { inner: next, state },
                )
                .await
            }
        });
        Self {
            inner,
            before_routing: self.before_routing,
        }
    }

    pub fn before_routing<F>(mut self, handler: F) -> Self
    where
        F: Fn(Request) -> Result<Request, HostResponse> + Send + Sync + 'static,
    {
        self.before_routing = Some(Arc::new(handler));
        self
    }

    pub async fn handle(&self, request: Request) -> HostResponse {
        let request = match &self.before_routing {
            Some(handler) => match handler(request) {
                Ok(request) => request,
                Err(response) => return response,
            },
            None => request,
        };
        self.inner.handle_routed(request.into_routed()).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyLimitExceeded;

impl std::fmt::Display for BodyLimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("request body exceeds limit")
    }
}

impl std::error::Error for BodyLimitExceeded {}

pub async fn to_bytes(body: Vec<u8>, limit: usize) -> Result<Vec<u8>, BodyLimitExceeded> {
    if body.len() > limit {
        Err(BodyLimitExceeded)
    } else {
        Ok(body)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionStage {
    ReadRequest,
    WriteResponse,
    UpgradeSession,
}

impl std::fmt::Display for ConnectionStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReadRequest => f.write_str("read request"),
            Self::WriteResponse => f.write_str("write response"),
            Self::UpgradeSession => f.write_str("upgrade session"),
        }
    }
}

#[derive(Debug)]
pub struct ConnectionFailure {
    pub stage: ConnectionStage,
    pub source: Box<dyn std::error::Error + Send + Sync + 'static>,
}

impl std::fmt::Display for ConnectionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "connection failure during {}: {}",
            self.stage, self.source
        )
    }
}

impl std::error::Error for ConnectionFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

pub type ConnectionFailureSink = Arc<dyn Fn(ConnectionFailure) + Send + Sync>;

pub fn stderr_connection_failure_sink() -> ConnectionFailureSink {
    Arc::new(|failure| {
        let _ = writeln!(std::io::stderr().lock(), "connection error: {failure}");
    })
}

pub use neco_server_runtime::bind_listener;

pub fn serve<S>(listener: TcpListener, app: App<S>, sink: ConnectionFailureSink) -> io::Result<()>
where
    S: Clone + Send + Sync + 'static,
{
    serve_until_stopped(listener, app, Arc::new(AtomicBool::new(false)), sink)
}

pub fn serve_until_stopped<S>(
    listener: TcpListener,
    app: App<S>,
    stop_requested: Arc<AtomicBool>,
    sink: ConnectionFailureSink,
) -> io::Result<()>
where
    S: Clone + Send + Sync + 'static,
{
    listener.set_nonblocking(true)?;
    while !stop_requested.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                let app = app.clone();
                let sink = Arc::clone(&sink);
                std::thread::spawn(move || {
                    if let Err(failure) = handle_connection(stream, app, &sink) {
                        sink(failure);
                    }
                });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn handle_connection<S>(
    mut stream: TcpStream,
    app: App<S>,
    sink: &ConnectionFailureSink,
) -> Result<(), ConnectionFailure>
where
    S: Clone + Send + Sync + 'static,
{
    let request = read_request(&mut stream).map_err(|source| ConnectionFailure {
        stage: ConnectionStage::ReadRequest,
        source: Box::new(source),
    })?;
    let host_response = {
        let app = app.clone();
        block_on(async move { app.handle(request).await })
    };
    write_response(stream, host_response, sink)
}

fn read_request(stream: &mut TcpStream) -> io::Result<Request> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before headers",
            ));
        }
        let read_slice = chunk.get(..read).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "read length out of bounds")
        })?;
        buffer.extend_from_slice(read_slice);
        if buffer.len() > MAX_REQUEST_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request headers exceed the configured limit",
            ));
        }
        if let Some(pos) = find_bytes(&buffer, b"\r\n\r\n") {
            break pos;
        }
    };

    let head = buffer.get(..header_end).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "header boundary out of bounds")
    })?;
    let head_str = std::str::from_utf8(head)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parse_method(parts.next().unwrap_or("GET"));
    let uri = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing request uri"))?;
    let (path, query) = match uri.split_once('?') {
        Some((path, query)) => (path, Some(query.to_owned())),
        None => (uri, None),
    };
    let repository_import = path == REPOSITORY_IMPORT_PATH;

    let mut request = Request::new(method, path);
    if let Some(query) = query {
        request = request.with_query(query);
    }

    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            request = request.with_header(name.trim(), value.trim());
        }
    }

    let content_length = match request.headers().get(http::header::CONTENT_LENGTH) {
        Some(value) => Some(
            value
                .parse::<usize>()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?,
        ),
        None => None,
    };
    if repository_import && content_length.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "repository import requires Content-Length",
        ));
    }
    let content_length = content_length.unwrap_or(0);
    let body_limit = if repository_import {
        MAX_REPOSITORY_IMPORT_BYTES
    } else {
        MAX_REQUEST_BODY_BYTES
    };
    if content_length > body_limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request body exceeds the configured limit",
        ));
    }
    let body_start = header_end + 4;
    let initial_body = buffer
        .get(body_start..)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "body offset out of bounds"))?;
    if initial_body.len() > content_length {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request body exceeds Content-Length",
        ));
    }
    if repository_import {
        let mut body = RepositoryImportBody::create().map_err(io::Error::other)?;
        body.file.write_all(initial_body)?;
        let mut received = initial_body.len();
        while received < content_length {
            let allowed = (content_length - received).min(chunk.len());
            let read_buf = chunk.get_mut(..allowed).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "read slice out of bounds")
            })?;
            let read = stream.read(read_buf)?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed before request body",
                ));
            }
            let write_slice = chunk.get(..read).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "write slice out of bounds")
            })?;
            body.file.write_all(write_slice)?;
            received += read;
        }
        body.finish(received)?;
        request.extensions_mut().insert(body);
        return Ok(request);
    }
    let mut body = initial_body.to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before request body",
            ));
        }
        if read > content_length - body.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request body exceeds Content-Length",
            ));
        }
        let read_slice = chunk.get(..read).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "read slice out of bounds")
        })?;
        body.extend_from_slice(read_slice);
    }
    request = request.with_body(body).map_err(io::Error::other)?;
    Ok(request)
}

fn write_response(
    mut stream: TcpStream,
    response: HostResponse,
    sink: &ConnectionFailureSink,
) -> Result<(), ConnectionFailure> {
    match response {
        HostResponse::Http(response) => {
            write_http_response(&mut stream, &response).map_err(|source| ConnectionFailure {
                stage: ConnectionStage::WriteResponse,
                source: Box::new(source),
            })
        }
        HostResponse::Upgrade(upgrade) => {
            let response = CoreResponse::new(StatusCode::from_u16(101))
                .with_header(http::header::UPGRADE, "websocket")
                .with_header(http::header::CONNECTION, "Upgrade")
                .with_header(http::header::SEC_WEBSOCKET_ACCEPT, upgrade.accept_key);
            write_http_response(&mut stream, &response).map_err(|source| ConnectionFailure {
                stage: ConnectionStage::WriteResponse,
                source: Box::new(source),
            })?;
            let websocket = WebSocket {
                stream: Arc::new(Mutex::new(stream)),
            };
            let sink = Arc::clone(sink);
            std::thread::spawn(move || {
                if let Err(source) = block_on((upgrade.callback)(websocket)) {
                    sink(ConnectionFailure {
                        stage: ConnectionStage::UpgradeSession,
                        source,
                    });
                }
            });
            Ok(())
        }
    }
}

fn write_http_response(stream: &mut TcpStream, response: &CoreResponse) -> io::Result<()> {
    let reason = reason_phrase(response.status);
    write!(
        stream,
        "HTTP/1.1 {} {}\r\n",
        response.status.as_u16(),
        reason
    )?;
    if response.headers.get(http::header::CONTENT_LENGTH).is_none() {
        write!(stream, "Content-Length: {}\r\n", response.body.len())?;
    }
    if response.headers.get(http::header::CONNECTION).is_none() {
        write!(stream, "Connection: close\r\n")?;
    }
    for (name, value) in response.headers.iter() {
        write!(stream, "{}: {}\r\n", name, value)?;
    }
    write!(stream, "\r\n")?;
    stream.write_all(&response.body)?;
    stream.flush()?;
    Ok(())
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn parse_method(method: &str) -> Method {
    match method {
        "GET" => Method::Get,
        "POST" => Method::Post,
        "PUT" => Method::Put,
        "DELETE" => Method::Delete,
        "PATCH" => Method::Patch,
        "HEAD" => Method::Head,
        "OPTIONS" => Method::Options,
        other => Method::Other(other.to_owned()),
    }
}

fn reason_phrase(status: StatusCode) -> &'static str {
    match status.as_u16() {
        101 => "Switching Protocols",
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        _ => "OK",
    }
}

fn block_on<F>(future: F) -> F::Output
where
    F: Future,
{
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn raw_waker() -> RawWaker {
        fn clone(_: *const ()) -> RawWaker {
            raw_waker()
        }
        fn wake(_: *const ()) {}
        fn wake_by_ref(_: *const ()) {}
        fn drop(_: *const ()) {}

        RawWaker::new(
            std::ptr::null(),
            &RawWakerVTable::new(clone, wake, wake_by_ref, drop),
        )
    }

    let waker = unsafe { Waker::from_raw(raw_waker()) };
    let mut future = Box::pin(future);
    let mut context = Context::from_waker(&waker);

    loop {
        match Pin::as_mut(&mut future).poll(&mut context) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

fn derive_accept_key(key: &str) -> Result<String, ServerFailure> {
    let mut sha1 = neco_sha1::Sha1::new();
    let _ = sha1.update(key.as_bytes());
    let _ = sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    neco_base64::encode(&sha1.finalize()).map_err(|source| {
        ServerFailure::new("derive_accept_key", "websocket accept key base64").with_source(source)
    })
}

fn encode_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.push(0x80 | opcode);
    let len = payload.len();
    if len < 126 {
        frame.push(len as u8);
    } else if len <= 0xFFFF {
        frame.push(126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

#[derive(Debug)]
struct WsFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

fn decode_ws_frame(stream: &mut impl Read) -> io::Result<WsFrame> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header)?;

    let fin = (header[0] & 0x80) != 0;
    let opcode = header[0] & 0x0F;
    let masked = (header[1] & 0x80) != 0;
    let len_field = (header[1] & 0x7F) as usize;

    if !masked {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client frame must be masked (RFC 6455 §5.1)",
        ));
    }

    let payload_len: usize = if len_field < 126 {
        len_field
    } else if len_field == 126 {
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf)?;
        u16::from_be_bytes(buf) as usize
    } else {
        let mut buf = [0u8; 8];
        stream.read_exact(&mut buf)?;
        let val = u64::from_be_bytes(buf);
        if val & 0x8000_0000_0000_0000 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "64-bit extended payload length MSB must be zero",
            ));
        }
        val as usize
    };

    if opcode >= 0x8 {
        if !fin {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control frame must not be fragmented (RFC 6455 §5.5)",
            ));
        }
        if payload_len > 125 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control frame payload must not exceed 125 bytes (RFC 6455 §5.5)",
            ));
        }
    }

    let mut mask = [0u8; 4];
    stream.read_exact(&mut mask)?;

    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload)?;
    for (i, byte) in payload.iter_mut().enumerate() {
        if let Some(&mask_byte) = mask.get(i % 4) {
            *byte ^= mask_byte;
        }
    }

    Ok(WsFrame {
        fin,
        opcode,
        payload,
    })
}

fn recv_ws_message(stream: &mut impl Read) -> io::Result<WebSocketMessage> {
    let first = decode_ws_frame(stream)?;
    if first.fin {
        return WebSocketMessage::from_frame(first);
    }
    let initial_opcode = first.opcode;
    let mut payload = first.payload;
    loop {
        let cont = decode_ws_frame(stream)?;
        if cont.opcode != 0x0 && cont.opcode < 0x8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected data frame received during continuation",
            ));
        }
        if cont.opcode >= 0x8 {
            return WebSocketMessage::from_frame(cont);
        }
        payload.extend_from_slice(&cont.payload);
        if cont.fin {
            break;
        }
    }
    WebSocketMessage::from_frame(WsFrame {
        fin: true,
        opcode: initial_opcode,
        payload,
    })
}

#[derive(Debug)]
pub enum WebSocketMessage {
    Binary(Vec<u8>),
    Text(String),
    Close(Option<(u16, String)>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
}

impl WebSocketMessage {
    pub fn binary(bytes: Vec<u8>) -> Self {
        Self::Binary(bytes)
    }

    fn opcode(&self) -> u8 {
        match self {
            Self::Text(_) => 0x1,
            Self::Binary(_) => 0x2,
            Self::Close(_) => 0x8,
            Self::Ping(_) => 0x9,
            Self::Pong(_) => 0xA,
        }
    }

    fn into_payload(self) -> Vec<u8> {
        match self {
            Self::Text(s) => s.into_bytes(),
            Self::Binary(b) => b,
            Self::Close(None) => Vec::new(),
            Self::Close(Some((code, reason))) => {
                let mut buf = code.to_be_bytes().to_vec();
                buf.extend_from_slice(reason.as_bytes());
                buf
            }
            Self::Ping(b) => b,
            Self::Pong(b) => b,
        }
    }

    fn from_frame(frame: WsFrame) -> io::Result<Self> {
        match frame.opcode {
            0x1 => {
                let s = String::from_utf8(frame.payload)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                Ok(Self::Text(s))
            }
            0x2 => Ok(Self::Binary(frame.payload)),
            0x8 => {
                let [b0, b1, rest @ ..] = frame.payload.as_slice() else {
                    return Ok(Self::Close(None));
                };
                let code = u16::from_be_bytes([*b0, *b1]);
                let reason = String::from_utf8_lossy(rest).into_owned();
                Ok(Self::Close(Some((code, reason))))
            }
            0x9 => Ok(Self::Ping(frame.payload)),
            0xA => Ok(Self::Pong(frame.payload)),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown WebSocket opcode: {other:#x}"),
            )),
        }
    }
}

pub struct WebSocket {
    stream: Arc<Mutex<TcpStream>>,
}

impl WebSocket {
    pub async fn send(&mut self, message: WebSocketMessage) -> Result<(), io::Error> {
        let opcode = message.opcode();
        let payload = message.into_payload();
        let frame = encode_ws_frame(opcode, &payload);
        let mut stream = match self.stream.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                drop(poisoned);
                return Err(io::Error::other("mutex poisoned"));
            }
        };
        stream.write_all(&frame)?;
        stream.flush()
    }

    pub async fn recv(&mut self) -> Result<WebSocketMessage, io::Error> {
        let mut stream = match self.stream.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                drop(poisoned);
                return Err(io::Error::other("mutex poisoned"));
            }
        };
        recv_ws_message(&mut *stream)
    }
}

pub struct WebSocketUpgrade {
    accept_key: String,
}

impl WebSocketUpgrade {
    pub fn from_request(request: &Request) -> Option<Self> {
        if !matches!(request.method(), Method::Get) {
            return None;
        }
        if !header_contains_token(request.headers().get(http::header::CONNECTION)?, "upgrade") {
            return None;
        }
        if !request
            .headers()
            .get(http::header::UPGRADE)?
            .eq_ignore_ascii_case("websocket")
        {
            return None;
        }
        if request.headers().get(http::header::SEC_WEBSOCKET_VERSION)? != "13" {
            return None;
        }
        let key = request.headers().get(http::header::SEC_WEBSOCKET_KEY)?;
        let accept_key = derive_accept_key(key).ok()?;
        Some(Self { accept_key })
    }

    pub fn on_upgrade<F, Fut, E>(self, callback: F) -> HostResponse
    where
        F: FnOnce(WebSocket) -> Fut + Send + 'static,
        Fut: Future<Output = Result<(), E>> + Send + 'static,
        E: std::error::Error + Send + Sync + 'static,
    {
        HostResponse::Upgrade(UpgradeResponse {
            accept_key: self.accept_key,
            callback: Box::new(move |socket| {
                Box::pin(async move {
                    callback(socket).await.map_err(|error| {
                        Box::new(error) as Box<dyn std::error::Error + Send + Sync + 'static>
                    })
                })
            }),
        })
    }
}

pub enum HostResponse {
    Http(CoreResponse),
    Upgrade(UpgradeResponse),
}

pub type Response = HostResponse;

type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;
type UpgradeCallback = Box<dyn FnOnce(WebSocket) -> BoxFuture<Result<(), BoxError>> + Send>;

pub struct UpgradeResponse {
    accept_key: String,
    callback: UpgradeCallback,
}

impl HostResponse {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Http(response) => response.status,
            Self::Upgrade(_) => StatusCode::from_u16(101),
        }
    }

    pub fn into_body(self) -> Vec<u8> {
        match self {
            Self::Http(response) => response.body,
            Self::Upgrade(_) => Vec::new(),
        }
    }
}

impl From<CoreResponse> for HostResponse {
    fn from(response: CoreResponse) -> Self {
        Self::Http(response)
    }
}

pub trait IntoResponse {
    fn into_response(self) -> HostResponse;
}

impl IntoResponse for HostResponse {
    fn into_response(self) -> HostResponse {
        self
    }
}

impl IntoResponse for CoreResponse {
    fn into_response(self) -> HostResponse {
        HostResponse::Http(self)
    }
}

impl IntoResponse for StatusCode {
    fn into_response(self) -> HostResponse {
        CoreResponse::new(self).into()
    }
}

impl IntoResponse for (StatusCode, &str) {
    fn into_response(self) -> HostResponse {
        CoreResponse::new(self.0)
            .with_body(self.1.as_bytes().to_vec())
            .into()
    }
}

impl<const N: usize, B> IntoResponse for ([(&'static str, &'static str); N], B)
where
    B: Into<Vec<u8>>,
{
    fn into_response(self) -> HostResponse {
        let mut response = CoreResponse::new(StatusCode::OK).with_body(self.1);
        for (name, value) in self.0 {
            response = response.with_header(name, value);
        }
        response.into()
    }
}

impl<const N: usize, B> IntoResponse for (StatusCode, [(&'static str, &'static str); N], B)
where
    B: Into<Vec<u8>>,
{
    fn into_response(self) -> HostResponse {
        let mut response = CoreResponse::new(self.0).with_body(self.2);
        for (name, value) in self.1 {
            response = response.with_header(name, value);
        }
        response.into()
    }
}

fn header_contains_token(value: &str, expected: &str) -> bool {
    value
        .split(',')
        .map(str::trim)
        .any(|token| token.eq_ignore_ascii_case(expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn import_temp_files() -> std::collections::BTreeSet<PathBuf> {
        let prefix = format!("neco-server-import-{}-", std::process::id());
        fs::read_dir(std::env::temp_dir())
            .expect("temporary directory")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(&prefix))
            })
            .collect()
    }

    #[test]
    fn disconnected_repository_imports_leave_no_temporary_files() {
        let before = import_temp_files();
        for _ in 0..8 {
            let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
            let address = listener.local_addr().expect("address");
            let reader = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().expect("accept");
                assert!(read_request(&mut stream).is_err());
            });
            let mut client = TcpStream::connect(address).expect("connect");
            client
                .write_all(
                    b"POST /xrpc/com.atproto.repo.importRepo HTTP/1.1\r\nContent-Length: 10\r\n\r\nx",
                )
                .expect("partial request");
            client.shutdown(std::net::Shutdown::Both).expect("shutdown");
            reader.join().expect("reader");
        }
        assert_eq!(import_temp_files(), before);
    }

    #[test]
    fn repository_import_body_is_kept_out_of_the_buffered_request_body() {
        let mut request = Request::new(Method::Post, REPOSITORY_IMPORT_PATH)
            .with_body(b"car".to_vec())
            .expect("with_body");
        assert!(request.inner.request.body.is_empty());
        let mut stream = request.take_repository_import().expect("stream");
        assert_eq!(stream.len(), 3);
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).expect("read");
        assert_eq!(bytes, b"car");
    }

    #[test]
    fn websocket_upgrade_requires_valid_handshake_headers() {
        let request = Request::new(Method::Get, "/ws")
            .with_header(http::header::CONNECTION, "keep-alive, Upgrade")
            .with_header(http::header::UPGRADE, "websocket")
            .with_header(http::header::SEC_WEBSOCKET_VERSION, "13")
            .with_header(http::header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==");

        assert!(WebSocketUpgrade::from_request(&request).is_some());
    }

    #[test]
    fn websocket_upgrade_rejects_non_upgrade_request() {
        let request = Request::new(Method::Post, "/ws")
            .with_header(http::header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==");

        assert!(WebSocketUpgrade::from_request(&request).is_none());
    }

    #[test]
    fn derive_accept_key_rfc6455_example() {
        assert_eq!(
            derive_accept_key("dGhlIHNhbXBsZSBub25jZQ==").expect("accept key"),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn encode_ws_frame_small_payload() {
        let frame = encode_ws_frame(0x2, b"hello");
        assert_eq!(frame[0], 0x82);
        assert_eq!(frame[1], 5);
        assert_eq!(&frame[2..], b"hello");
    }

    #[test]
    fn encode_ws_frame_medium_payload() {
        let payload = vec![0xABu8; 200];
        let frame = encode_ws_frame(0x2, &payload);
        assert_eq!(frame[0], 0x82);
        assert_eq!(frame[1], 126);
        assert_eq!(u16::from_be_bytes([frame[2], frame[3]]), 200);
        assert_eq!(&frame[4..], payload.as_slice());
    }

    #[test]
    fn encode_ws_frame_close_with_status() {
        let mut payload = 1000u16.to_be_bytes().to_vec();
        payload.extend_from_slice(b"ok");
        let frame = encode_ws_frame(0x8, &payload);
        assert_eq!(frame[0], 0x88);
        assert_eq!(frame[1], 4);
        assert_eq!(u16::from_be_bytes([frame[2], frame[3]]), 1000);
        assert_eq!(&frame[4..], b"ok");
    }

    fn make_masked_frame(opcode: u8, fin: bool, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut frame = Vec::new();
        let byte0 = if fin { 0x80 } else { 0x00 } | opcode;
        frame.push(byte0);
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | len as u8);
        } else if len <= 0xFFFF {
            frame.push(0x80 | 126u8);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127u8);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        frame
    }

    #[test]
    fn decode_ws_frame_unmask_binary() {
        let payload = b"hello world";
        let mask = [0x12, 0x34, 0x56, 0x78];
        let raw = make_masked_frame(0x2, true, payload, mask);
        let mut cursor = io::Cursor::new(raw);
        let frame = decode_ws_frame(&mut cursor).unwrap();
        assert!(frame.fin);
        assert_eq!(frame.opcode, 0x2);
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn decode_ws_frame_close_frame() {
        let mut payload = 1001u16.to_be_bytes().to_vec();
        payload.extend_from_slice(b"going away");
        let mask = [0xAA, 0xBB, 0xCC, 0xDD];
        let raw = make_masked_frame(0x8, true, &payload, mask);
        let mut cursor = io::Cursor::new(raw);
        let frame = decode_ws_frame(&mut cursor).unwrap();
        assert_eq!(frame.opcode, 0x8);
        assert_eq!(frame.payload, payload);
    }

    #[test]
    fn decode_ws_frame_rejects_unmasked() {
        let raw = vec![0x82u8, 0x05, b'h', b'e', b'l', b'l', b'o'];
        let mut cursor = io::Cursor::new(raw);
        let err = decode_ws_frame(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn decode_ws_frame_rejects_oversized_control_frame() {
        let payload = vec![0u8; 126];
        let mask = [0x01, 0x02, 0x03, 0x04];
        let raw = make_masked_frame(0x8, true, &payload, mask);
        let mut cursor = io::Cursor::new(raw);
        let err = decode_ws_frame(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn encode_decode_roundtrip() {
        let original = b"roundtrip payload test";
        let mask = [0x11, 0x22, 0x33, 0x44];
        let server_frame = encode_ws_frame(0x2, original);
        let payload_from_server = &server_frame[2..];
        let raw_client = make_masked_frame(0x2, true, payload_from_server, mask);
        let mut cursor = io::Cursor::new(raw_client);
        let frame = decode_ws_frame(&mut cursor).unwrap();
        assert_eq!(frame.payload, payload_from_server);
    }

    #[test]
    fn recv_reassembles_continuation_frames() {
        let mask = [0x11, 0x22, 0x33, 0x44];
        let mut raw = Vec::new();
        raw.extend_from_slice(&make_masked_frame(0x2, false, b"hel", mask));
        raw.extend_from_slice(&make_masked_frame(0x0, false, b"lo ", mask));
        raw.extend_from_slice(&make_masked_frame(0x0, true, b"world", mask));

        let mut cursor = io::Cursor::new(raw);
        let msg = recv_ws_message(&mut cursor).unwrap();
        match msg {
            WebSocketMessage::Binary(data) => assert_eq!(data, b"hello world"),
            other => panic!("expected Binary, got {other:?}"),
        }
    }

    #[test]
    fn http_host_file_failure_keeps_io_source() {
        use std::error::Error;
        let missing_dir = std::env::temp_dir().join(format!(
            "neco-http-host-missing-{}-{}",
            std::process::id(),
            IMPORT_BODY_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let failure = RepositoryImportBody::create_in(&missing_dir)
            .err()
            .expect("missing directory must fail");
        assert_eq!(failure.condition(), "repository import body file");
        assert!(failure
            .source()
            .and_then(|source| source.downcast_ref::<io::Error>())
            .is_some());
    }

    #[test]
    fn http_host_connection_failure_reaches_sink() {
        use std::error::Error;
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let (tx, rx) = std::sync::mpsc::channel();
        let sink: ConnectionFailureSink = Arc::new(move |failure| {
            let _ = tx.send(failure);
        });
        let app = App::new(());
        let handle =
            std::thread::spawn(move || serve_until_stopped(listener, app, server_stop, sink));
        let client = TcpStream::connect(addr).expect("connect");
        client.shutdown(std::net::Shutdown::Both).expect("shutdown");
        drop(client);
        let failure = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("connection failure");
        stop.store(true, Ordering::Release);
        handle.join().expect("join").expect("serve");
        assert_eq!(failure.stage, ConnectionStage::ReadRequest);
        assert!(failure
            .source()
            .and_then(|source| source.downcast_ref::<io::Error>())
            .is_some());
    }

    #[test]
    fn http_host_upgrade_session_failure_reaches_sink() {
        use std::error::Error;
        #[derive(Debug)]
        struct UpgradeTestError;
        impl std::fmt::Display for UpgradeTestError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("upgrade session failed")
            }
        }
        impl std::error::Error for UpgradeTestError {}

        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("addr");
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let (tx, rx) = std::sync::mpsc::channel();
        let sink: ConnectionFailureSink = Arc::new(move |failure| {
            let _ = tx.send(failure);
        });
        let app = App::new(()).route(
            "/ws",
            any(|req: Request, _state: ()| async move {
                let ws = WebSocketUpgrade::from_request(&req).expect("ws upgrade");
                ws.on_upgrade(|_socket| async move { Err(UpgradeTestError) })
            }),
        );
        let handle =
            std::thread::spawn(move || serve_until_stopped(listener, app, server_stop, sink));
        let mut client = TcpStream::connect(addr).expect("connect");
        write!(
            client,
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        .expect("write upgrade");
        let failure = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("upgrade failure");
        stop.store(true, Ordering::Release);
        handle.join().expect("join").expect("serve");
        assert_eq!(failure.stage, ConnectionStage::UpgradeSession);
        assert!(failure
            .source()
            .and_then(|source| source.downcast_ref::<UpgradeTestError>())
            .is_some());
    }
}
