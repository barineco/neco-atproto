use crate::{
    adapter::{Context, Origin},
    client::Client,
    http_url::{HttpUrl, HttpUrlFailure},
    stream::{self, StreamMessage},
};
use neco_atproto_sync::{
    RawWebSocketEnd, RawWebSocketReceive, WebSocketCancellation, WebSocketCondition,
    WebSocketControl, WebSocketFailure, WebSocketFrameSource, WebSocketPhase,
};
use necoherence::exact_json::JsonValue;
use std::{fmt, time::Instant};

const OPERATION: &str = "com.atproto.sync.subscribeRepos";
#[derive(Debug, Clone, PartialEq)]
pub struct SubscribeReposParameters {
    pub cursor: Option<SubscriptionCursor>,
    pub extras: Vec<(String, JsonValue)>,
}
pub type SubscribeReposMessage =
    crate::lexicon::com_atproto_sync_subscribeRepos__defs_main_message_schema;
#[derive(Clone)]
pub struct SubscriptionEndpoint {
    url: HttpUrl,
}
impl SubscriptionEndpoint {
    pub fn new(value: &str) -> Result<Self, SubscriptionFailure> {
        Self::parse(value, false)
    }
    pub fn development(value: &str) -> Result<Self, SubscriptionFailure> {
        Self::parse(value, true)
    }
    fn parse(value: &str, development: bool) -> Result<Self, SubscriptionFailure> {
        let fail = |condition| {
            SubscriptionFailure::local(
                value,
                SubscriptionPhase::Endpoint,
                SubscriptionCondition::Endpoint(condition),
            )
        };
        let url = url::Url::parse(value).map_err(|cause| {
            fail(EndpointCondition::Scheme).caused(SubscriptionCause::EndpointParse(
                HttpUrlFailure::from_parse(cause),
            ))
        })?;
        if !matches!(url.scheme(), "ws" | "wss")
            || (!development && (url.scheme() != "wss" || url.port().is_some_and(|p| p != 443)))
        {
            return Err(fail(EndpointCondition::Scheme));
        }
        if url.host_str().is_none() {
            return Err(fail(EndpointCondition::Scheme));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(fail(EndpointCondition::UserInfo));
        }
        if url.fragment().is_some() {
            return Err(fail(EndpointCondition::Fragment));
        }
        if url.query().is_some() {
            let condition = if url.query_pairs().any(|(key, _)| key == "generation") {
                EndpointCondition::UnsupportedGeneration
            } else {
                EndpointCondition::SubscriptionQuery
            };
            return Err(fail(condition));
        }
        if url.path() != "/" {
            return Err(fail(EndpointCondition::SubscriptionPath));
        }
        Ok(Self {
            url: HttpUrl::from_url(url),
        })
    }
    pub fn as_url(&self) -> &HttpUrl {
        &self.url
    }
}
impl fmt::Debug for SubscriptionEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SubscriptionEndpoint([validated])")
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SubscriptionCursor(i64);
impl SubscriptionCursor {
    pub fn new(value: i64) -> Result<Self, SubscriptionFailure> {
        if value < 0 {
            return Err(SubscriptionFailure::local(
                "",
                SubscriptionPhase::Parameters,
                SubscriptionCondition::Sequence(SequenceCondition::Range),
            ));
        }
        Ok(Self(value))
    }
    pub fn as_i64(self) -> i64 {
        self.0
    }
}
#[derive(Clone, Default)]
pub struct SubscriptionControl {
    transport: WebSocketControl,
}
impl SubscriptionControl {
    pub fn new(cancellation: WebSocketCancellation, deadline: Option<Instant>) -> Self {
        Self {
            transport: WebSocketControl::new(cancellation, deadline),
        }
    }
    pub fn cancellation(&self) -> WebSocketCancellation {
        self.transport.cancellation()
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.transport.deadline()
    }
}
#[derive(Clone)]
pub struct SubscriptionRequest {
    endpoint: SubscriptionEndpoint,
    cursor: Option<SubscriptionCursor>,
    descriptor: &'static crate::adapter::Subscription,
    context: &'static Context,
    message_origins: Vec<Origin>,
}
impl SubscriptionRequest {
    pub(crate) fn new(
        _client: &Client,
        context: &'static Context,
        library: &'static crate::adapter::AdapterLibrary,
        endpoint: SubscriptionEndpoint,
        parameters: SubscribeReposParameters,
    ) -> Result<Self, SubscriptionFailure> {
        let descriptor = library.subscription(OPERATION).ok_or_else(|| {
            SubscriptionFailure::local(
                endpoint.url.as_str(),
                SubscriptionPhase::Parameters,
                SubscriptionCondition::Descriptor,
            )
        })?;
        let origins_load_failure = |cause| {
            SubscriptionFailure::local(
                endpoint.url.as_str(),
                SubscriptionPhase::Parameters,
                SubscriptionCondition::Descriptor,
            )
            .caused(SubscriptionCause::Sdk(crate::client::SdkFailure::new(
                OPERATION,
                crate::client::ExecutionPhase::Codec,
                crate::client::SdkFailureKind::Runtime,
                crate::client::SdkCause::Runtime(crate::adapter::AdapterRuntimeFailure::Load(
                    cause,
                )),
            )))
        };
        let param_origins =
            crate::adapter::origins_for(&descriptor.params).map_err(origins_load_failure)?;
        let mut message_origins = crate::adapter::origins_for(&descriptor.message.type_id)
            .map_err(origins_load_failure)?;
        message_origins.push(descriptor.source.clone());
        let result = (|| {
            if !parameters.extras.is_empty() {
                let condition = if parameters
                    .extras
                    .iter()
                    .any(|(name, _)| name == "generation")
                {
                    EndpointCondition::UnsupportedGeneration
                } else {
                    EndpointCondition::UnsupportedParameter
                };
                return Err(SubscriptionFailure::local(
                    endpoint.url.as_str(),
                    SubscriptionPhase::Parameters,
                    SubscriptionCondition::Endpoint(condition),
                ));
            }
            let mut fields = Vec::new();
            if let Some(cursor_val) = parameters.cursor {
                fields.push((
                    "cursor".to_owned(),
                    JsonValue::Int(cursor_val.as_i64().into()),
                ));
            }
            let raw_params = JsonValue::Obj(fields);
            crate::adapter::validate_value(context, &descriptor.params, &raw_params).map_err(
                |cause| {
                    SubscriptionFailure::local(
                        endpoint.url.as_str(),
                        SubscriptionPhase::Parameters,
                        SubscriptionCondition::Parameters,
                    )
                    .caused(SubscriptionCause::Sdk(
                        crate::client::SdkFailure::new(
                            OPERATION,
                            crate::client::ExecutionPhase::Codec,
                            crate::client::SdkFailureKind::Runtime,
                            crate::client::SdkCause::Runtime(cause),
                        ),
                    ))
                },
            )?;
            Ok(Self {
                endpoint,
                cursor: parameters.cursor,
                descriptor,
                context,
                message_origins,
            })
        })();
        result.map_err(|mut failure: SubscriptionFailure| {
            failure.origins = param_origins;
            failure.origins.push(descriptor.source.clone());
            failure
        })
    }
    pub fn endpoint(&self) -> &SubscriptionEndpoint {
        &self.endpoint
    }
    pub fn cursor(&self) -> Option<SubscriptionCursor> {
        self.cursor
    }
    pub fn upgrade_url(&self) -> HttpUrl {
        let mut url = self.endpoint.url.as_url().clone();
        url.set_path(&self.descriptor.path);
        if let Some(cursor) = self.cursor {
            url.query_pairs_mut()
                .append_pair("cursor", &cursor.0.to_string());
        }
        HttpUrl::from_url(url)
    }
    pub fn resume(
        &self,
        processed_cursor: SubscriptionCursor,
    ) -> Result<Self, SubscriptionFailure> {
        let mut request = self.clone();
        request.cursor = Some(processed_cursor);
        Ok(request)
    }
    pub fn open(
        &self,
        control: SubscriptionControl,
    ) -> Result<SubscriptionOpen, SubscriptionFailure> {
        match WebSocketFrameSource::connect_raw(
            self.upgrade_url().as_str(),
            control.transport.clone(),
        ) {
            Ok(Some(socket)) => Ok(SubscriptionOpen::Open(Subscription {
                request: self.clone(),
                socket,
                control,
                last_received: None,
                end: None,
            })),
            Ok(None) => Ok(SubscriptionOpen::Cancelled),
            Err(cause) => Err(self.transport_failure(cause, None)),
        }
    }
    fn transport_failure(
        &self,
        cause: WebSocketFailure,
        last: Option<SubscriptionCursor>,
    ) -> SubscriptionFailure {
        let condition = if cause.condition == WebSocketCondition::DeadlineExceeded {
            SubscriptionCondition::DeadlineExceeded
        } else {
            SubscriptionCondition::Transport(cause.condition)
        };
        let mut failure = SubscriptionFailure::local(
            self.endpoint.url.as_str(),
            SubscriptionPhase::Transport(cause.phase),
            condition,
        )
        .caused(SubscriptionCause::Transport(cause));
        failure.requested = self.cursor;
        failure.last_received = last;
        failure
    }
}
pub enum SubscriptionOpen {
    Open(Subscription),
    Cancelled,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubscriptionEnd {
    Cancelled,
    Closed,
    LocalClosed,
    PeerClosed { code: Option<u16>, reason: String },
    Failed,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubscriptionWebSocketControl {
    Ping(Vec<u8>),
    Pong(Vec<u8>),
}
pub enum SubscriptionReceive {
    Delivery(SubscriptionDelivery),
    Ignored { op: i128, t: Option<String> },
    Control(SubscriptionWebSocketControl),
    End(SubscriptionEnd),
}
pub struct SubscriptionDelivery {
    pub message: SubscribeReposMessage,
    pub raw_bytes: Vec<u8>,
    pub sequence: Option<SubscriptionCursor>,
    pub origins: Vec<Origin>,
}
pub struct Subscription {
    request: SubscriptionRequest,
    socket: WebSocketFrameSource,
    control: SubscriptionControl,
    last_received: Option<SubscriptionCursor>,
    end: Option<SubscriptionEnd>,
}
impl Subscription {
    pub fn last_received_cursor(&self) -> Option<SubscriptionCursor> {
        self.last_received
    }
    pub fn control(&self) -> &SubscriptionControl {
        &self.control
    }
    fn end(&mut self, raw: RawWebSocketEnd) -> SubscriptionEnd {
        let end = match raw {
            RawWebSocketEnd::Cancelled => SubscriptionEnd::Cancelled,
            RawWebSocketEnd::Closed => SubscriptionEnd::Closed,
            RawWebSocketEnd::LocalClosed => SubscriptionEnd::LocalClosed,
            RawWebSocketEnd::PeerClosed { code, reason } => {
                SubscriptionEnd::PeerClosed { code, reason }
            }
        };
        self.end = Some(end.clone());
        end
    }
    fn fail(&mut self, mut failure: SubscriptionFailure, bytes: Vec<u8>) -> SubscriptionFailure {
        self.socket.shutdown_local();
        self.end = Some(SubscriptionEnd::Failed);
        failure.requested = self.request.cursor;
        failure.last_received = self.last_received;
        failure.raw_bytes = Some(bytes);
        failure.origins = self.request.message_origins.clone();
        failure
    }
    pub fn receive(&mut self) -> Result<SubscriptionReceive, SubscriptionFailure> {
        if let Some(end) = &self.end {
            return Ok(SubscriptionReceive::End(end.clone()));
        }
        loop {
            let raw = match self.socket.receive_raw() {
                Ok(raw) => raw,
                Err(cause) => {
                    self.end = Some(SubscriptionEnd::Failed);
                    return Err(self.request.transport_failure(cause, self.last_received));
                }
            };
            match raw {
                RawWebSocketReceive::WaitElapsed => continue,
                RawWebSocketReceive::Ping(bytes) => {
                    return Ok(SubscriptionReceive::Control(
                        SubscriptionWebSocketControl::Ping(bytes),
                    ))
                }
                RawWebSocketReceive::Pong(bytes) => {
                    return Ok(SubscriptionReceive::Control(
                        SubscriptionWebSocketControl::Pong(bytes),
                    ))
                }
                RawWebSocketReceive::End(end) => {
                    return Ok(SubscriptionReceive::End(self.end(end)))
                }
                RawWebSocketReceive::Binary(bytes) => {
                    let frame = match stream::decode_frame(&bytes) {
                        Ok(frame) => frame,
                        Err(cause) => {
                            return Err(self.fail(
                                SubscriptionFailure::local(
                                    self.request.endpoint.url.as_str(),
                                    SubscriptionPhase::Frame,
                                    SubscriptionCondition::Frame,
                                )
                                .caused(SubscriptionCause::Frame(cause)),
                                bytes,
                            ))
                        }
                    };
                    let message = match stream::decode_message(self.request.context, &frame) {
                        Ok(message) => message,
                        Err(cause) => {
                            let observed = stream::rejected_sequence(&frame)
                                .filter(|value| *value <= 0 || *value > i128::from(i64::MAX));
                            let mut failure = SubscriptionFailure::local(
                                self.request.endpoint.url.as_str(),
                                if observed.is_some() {
                                    SubscriptionPhase::Sequence
                                } else {
                                    SubscriptionPhase::Message
                                },
                                if observed.is_some() {
                                    SubscriptionCondition::Sequence(SequenceCondition::Range)
                                } else {
                                    SubscriptionCondition::Message
                                },
                            )
                            .caused(SubscriptionCause::Message(cause));
                            failure.observed = observed;
                            return Err(self.fail(failure, bytes));
                        }
                    };
                    match message {
                        StreamMessage::Ignored { op, t } => {
                            return Ok(SubscriptionReceive::Ignored {
                                op,
                                t: t.map(str::to_owned),
                            })
                        }
                        StreamMessage::Error { error, message } => {
                            let error = error.to_owned();
                            let message = message.map(str::to_owned);
                            let declared = self
                                .request
                                .descriptor
                                .declared_errors
                                .iter()
                                .find(|declared| declared.name == error);
                            let remote = RemoteSubscriptionError {
                                classification: if declared.is_some() {
                                    RemoteErrorClassification::Declared
                                } else {
                                    RemoteErrorClassification::Unknown
                                },
                                error,
                                message,
                                origin: declared
                                    .map(|declared| declared.source.clone())
                                    .unwrap_or_else(|| self.request.descriptor.source.clone()),
                            };
                            return Err(self.fail(
                                SubscriptionFailure::local(
                                    self.request.endpoint.url.as_str(),
                                    SubscriptionPhase::Message,
                                    SubscriptionCondition::RemoteError,
                                )
                                .caused(SubscriptionCause::Remote(remote)),
                                bytes,
                            ));
                        }
                        StreamMessage::Message {
                            variant,
                            value,
                            mut origins,
                            ..
                        } => {
                            let sequence = if variant == "#info" {
                                None
                            } else {
                                let Some(observed) = crate::stream::message_seq(&value) else {
                                    return Err(self.fail(
                                        SubscriptionFailure::local(
                                            self.request.endpoint.url.as_str(),
                                            SubscriptionPhase::Sequence,
                                            SubscriptionCondition::Sequence(
                                                SequenceCondition::Range,
                                            ),
                                        ),
                                        bytes,
                                    ));
                                };
                                if observed <= 0 {
                                    return Err(self.fail(
                                        SubscriptionFailure::local(
                                            self.request.endpoint.url.as_str(),
                                            SubscriptionPhase::Sequence,
                                            SubscriptionCondition::Sequence(
                                                SequenceCondition::Range,
                                            ),
                                        )
                                        .sequence(observed),
                                        bytes,
                                    ));
                                }
                                let invalid = self.last_received.map_or(
                                    self.request
                                        .cursor
                                        .is_some_and(|requested| observed < requested.0),
                                    |previous| observed <= previous.0,
                                );
                                if invalid {
                                    return Err(self.fail(
                                        SubscriptionFailure::local(
                                            self.request.endpoint.url.as_str(),
                                            SubscriptionPhase::Sequence,
                                            SubscriptionCondition::Sequence(
                                                SequenceCondition::NonIncreasing,
                                            ),
                                        )
                                        .sequence(observed),
                                        bytes,
                                    ));
                                }
                                Some(SubscriptionCursor(observed))
                            };
                            origins.push(self.request.descriptor.source.clone());
                            let delivery = SubscriptionDelivery {
                                message: value,
                                raw_bytes: bytes,
                                sequence,
                                origins,
                            };
                            if let Some(sequence) = sequence {
                                self.last_received = Some(sequence)
                            }
                            return Ok(SubscriptionReceive::Delivery(delivery));
                        }
                    }
                }
            }
        }
    }
    pub fn close(&mut self) -> Result<SubscriptionEnd, SubscriptionFailure> {
        if let Some(end) = &self.end {
            return Ok(end.clone());
        }
        match self.socket.close_raw() {
            Ok(end) => Ok(self.end(end)),
            Err(cause) => {
                self.end = Some(SubscriptionEnd::Failed);
                Err(self.request.transport_failure(cause, self.last_received))
            }
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointCondition {
    Scheme,
    UserInfo,
    Fragment,
    SubscriptionQuery,
    SubscriptionPath,
    UnsupportedGeneration,
    UnsupportedParameter,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SequenceCondition {
    Range,
    NonIncreasing,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubscriptionPhase {
    Endpoint,
    Parameters,
    Transport(WebSocketPhase),
    Frame,
    Message,
    Sequence,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubscriptionCondition {
    Endpoint(EndpointCondition),
    Descriptor,
    Parameters,
    Transport(WebSocketCondition),
    DeadlineExceeded,
    Frame,
    Message,
    Sequence(SequenceCondition),
    RemoteError,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteErrorClassification {
    Declared,
    Unknown,
}
#[derive(Debug)]
pub struct RemoteSubscriptionError {
    pub classification: RemoteErrorClassification,
    pub error: String,
    pub message: Option<String>,
    pub origin: Origin,
}
impl fmt::Display for RemoteSubscriptionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.message {
            Some(message) => write!(f, "{:?} {}: {}", self.classification, self.error, message),
            None => write!(f, "{:?} {}", self.classification, self.error),
        }
    }
}
impl std::error::Error for RemoteSubscriptionError {}
pub enum SubscriptionCause {
    EndpointParse(HttpUrlFailure),
    Sdk(crate::SdkFailure),
    Transport(WebSocketFailure),
    Frame(crate::drisl::DecodeFailure),
    Message(stream::MessageFailure),
    Remote(RemoteSubscriptionError),
}
impl fmt::Debug for SubscriptionCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EndpointParse(_) => "EndpointParse",
            Self::Sdk(_) => "Sdk",
            Self::Transport(_) => "Transport",
            Self::Frame(_) => "Frame",
            Self::Message(_) => "Message",
            Self::Remote(_) => "Remote",
        })
    }
}
impl fmt::Display for SubscriptionCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for SubscriptionCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::EndpointParse(cause) => Some(cause),
            Self::Sdk(cause) => Some(cause),
            Self::Transport(cause) => Some(cause),
            Self::Frame(cause) => Some(cause),
            Self::Message(cause) => Some(cause),
            Self::Remote(cause) => Some(cause),
        }
    }
}
pub struct SubscriptionFailure {
    pub operation_identity: &'static str,
    pub phase: SubscriptionPhase,
    pub condition: SubscriptionCondition,
    endpoint: String,
    requested: Option<SubscriptionCursor>,
    last_received: Option<SubscriptionCursor>,
    observed: Option<i128>,
    raw_bytes: Option<Vec<u8>>,
    cause: Option<SubscriptionCause>,
    origins: Vec<Origin>,
}
impl SubscriptionFailure {
    fn local(endpoint: &str, phase: SubscriptionPhase, condition: SubscriptionCondition) -> Self {
        Self {
            operation_identity: OPERATION,
            phase,
            condition,
            endpoint: endpoint.into(),
            requested: None,
            last_received: None,
            observed: None,
            raw_bytes: None,
            cause: None,
            origins: Vec::new(),
        }
    }
    fn caused(mut self, cause: SubscriptionCause) -> Self {
        self.cause = Some(cause);
        self
    }
    fn sequence(mut self, observed: i64) -> Self {
        self.observed = Some(i128::from(observed));
        self
    }
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
    pub fn requested_cursor(&self) -> Option<SubscriptionCursor> {
        self.requested
    }
    pub fn last_received_cursor(&self) -> Option<SubscriptionCursor> {
        self.last_received
    }
    pub fn observed_sequence(&self) -> Option<i128> {
        self.observed
    }
    pub fn raw_bytes(&self) -> Option<&[u8]> {
        self.raw_bytes.as_deref()
    }
    pub fn cause(&self) -> Option<&SubscriptionCause> {
        self.cause.as_ref()
    }
    pub fn origins(&self) -> &[Origin] {
        &self.origins
    }
    pub fn retry_advice(&self) -> SubscriptionRetryAdvice {
        match self.condition {
            SubscriptionCondition::Transport(WebSocketCondition::UpgradeRejected(
                429 | 500 | 502 | 503 | 504,
            )) => SubscriptionRetryAdvice::AfterCallerSelectedDelay,
            SubscriptionCondition::Transport(WebSocketCondition::UpgradeRejected(501)) => {
                SubscriptionRetryAdvice::DoNotRetry
            }
            SubscriptionCondition::Transport(WebSocketCondition::Io(_)) => {
                SubscriptionRetryAdvice::ExplicitReconnect
            }
            _ => SubscriptionRetryAdvice::CallerDecision,
        }
    }
}
impl fmt::Debug for SubscriptionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubscriptionFailure")
            .field("phase", &self.phase)
            .field("condition", &self.condition)
            .finish()
    }
}
impl fmt::Display for SubscriptionFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Subscription {:?}: {:?}", self.phase, self.condition)
    }
}
impl std::error::Error for SubscriptionFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.cause
            .as_ref()
            .map(|cause| cause as &dyn std::error::Error)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubscriptionRetryAdvice {
    AfterCallerSelectedDelay,
    ExplicitReconnect,
    DoNotRetry,
    CallerDecision,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    fn parameters(cursor: Option<SubscriptionCursor>) -> SubscribeReposParameters {
        SubscribeReposParameters {
            cursor,
            extras: vec![],
        }
    }
    #[test]
    fn endpoint_generation_and_parameter_extras_are_rejected_before_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("ws://{}", listener.local_addr().unwrap());
        assert!(
            matches!(SubscriptionEndpoint::development(&format!("{origin}?generation=secret")), Err(failure) if failure.condition == SubscriptionCondition::Endpoint(EndpointCondition::UnsupportedGeneration))
        );
        let client = Client::new().unwrap();
        for name in ["generation", "unsupported"] {
            let mut parameter = parameters(None);
            parameter
                .extras
                .push((name.into(), JsonValue::Str("secret".into())));
            let Err(failure) = client.subscription_request(
                SubscriptionEndpoint::development(&origin).unwrap(),
                parameter,
            ) else {
                panic!()
            };
            assert_eq!(
                failure.condition,
                SubscriptionCondition::Endpoint(if name == "generation" {
                    EndpointCondition::UnsupportedGeneration
                } else {
                    EndpointCondition::UnsupportedParameter
                })
            );
        }
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
    #[test]
    fn parameter_range_and_endpoint_validation_have_no_effects() {
        let client = Client::new().unwrap();
        assert!(SubscriptionCursor::new(-1).is_err());
        assert_eq!(
            client
                .subscription_request(
                    SubscriptionEndpoint::development("ws://127.0.0.1:1").unwrap(),
                    parameters(Some(SubscriptionCursor::new(0).unwrap()))
                )
                .unwrap()
                .cursor(),
            Some(SubscriptionCursor(0))
        );
        for endpoint in [
            "ws://internet.example",
            "wss://internet.example:8443",
            "wss://user:secret@internet.example",
            "wss://internet.example/#secret",
            "wss://internet.example/?cursor=4",
            "wss://internet.example/path",
        ] {
            assert!(SubscriptionEndpoint::new(endpoint).is_err());
        }
        assert!(SubscriptionEndpoint::new("wss://internet.example:443").is_ok());
    }
    #[test]
    fn retained_request_resume_uses_caller_processed_cursor_exactly() {
        let client = Client::new().unwrap();
        let request = client
            .subscription_request(
                SubscriptionEndpoint::development("ws://127.0.0.1:1").unwrap(),
                parameters(None),
            )
            .unwrap();
        for number in [
            0,
            9007199254740991,
            9007199254740992,
            9007199254740993,
            i64::MAX,
        ] {
            let resumed = request
                .resume(SubscriptionCursor::new(number).unwrap())
                .unwrap();
            assert_eq!(resumed.cursor(), Some(SubscriptionCursor(number)));
            assert_eq!(
                resumed.upgrade_url().as_url().query(),
                Some(format!("cursor={number}").as_str())
            );
            assert_eq!(request.cursor(), None);
        }
    }
    #[test]
    fn pre_cancel_and_resolution_deadline_have_no_connection_effects() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = Client::new().unwrap();
        let request = client
            .subscription_request(
                SubscriptionEndpoint::development(&format!(
                    "ws://{}",
                    listener.local_addr().unwrap()
                ))
                .unwrap(),
                parameters(None),
            )
            .unwrap();
        let cancellation = WebSocketCancellation::default();
        cancellation.cancel();
        assert!(matches!(
            request.open(SubscriptionControl::new(cancellation, None)),
            Ok(SubscriptionOpen::Cancelled)
        ));
        let Err(failure) = request.open(SubscriptionControl::new(
            WebSocketCancellation::default(),
            Some(Instant::now()),
        )) else {
            panic!()
        };
        assert_eq!(failure.condition, SubscriptionCondition::DeadlineExceeded);
        assert_eq!(
            failure.phase,
            SubscriptionPhase::Transport(WebSocketPhase::Resolution)
        );
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn subscription_failure_source_chains_through_subscription_cause() {
        use std::error::Error;
        let remote_failure = SubscriptionFailure::local(
            "wss://pds.example",
            SubscriptionPhase::Message,
            SubscriptionCondition::RemoteError,
        )
        .caused(SubscriptionCause::Remote(RemoteSubscriptionError {
            classification: RemoteErrorClassification::Declared,
            error: "FutureCursor".into(),
            message: Some("cursor in future".into()),
            origin: crate::initialize_adapter()
                .unwrap()
                .subscription(OPERATION)
                .unwrap()
                .source
                .clone(),
        }));
        let hop1 = remote_failure.source().expect("SubscriptionCause source");
        assert!(hop1.downcast_ref::<SubscriptionCause>().is_some());
        let hop2 = hop1.source().expect("RemoteSubscriptionError source");
        let remote = hop2
            .downcast_ref::<RemoteSubscriptionError>()
            .expect("downcast RemoteSubscriptionError");
        assert_eq!(remote.error, "FutureCursor");

        let sdk_failure = SubscriptionFailure::local(
            "wss://pds.example",
            SubscriptionPhase::Parameters,
            SubscriptionCondition::Parameters,
        )
        .caused(SubscriptionCause::Sdk(crate::client::SdkFailure::new(
            OPERATION,
            crate::client::ExecutionPhase::Context,
            crate::client::SdkFailureKind::Policy,
            crate::client::SdkCause::Policy(crate::execution_policy::PolicyFailure::Origin),
        )));
        let hop1 = sdk_failure.source().expect("SubscriptionCause");
        let hop2 = hop1.source().expect("SdkFailure");
        let hop3 = hop2.source().expect("SdkCause");
        let hop4 = hop3.source().expect("PolicyFailure");
        assert!(matches!(
            hop4.downcast_ref::<crate::execution_policy::PolicyFailure>(),
            Some(crate::execution_policy::PolicyFailure::Origin)
        ));
    }
}
