//! `com.atproto.sync.subscribeRepos` の WebSocket ハンドラーを提供する。

use std::sync::Arc;

use neco_atproto_core::Did;
use neco_atproto_repo::blockstore::BlockStore;
use neco_atproto_repo::commit_manager::{CommitEvent, CommitHook};
use neco_atproto_server_core::context::ServerFailure;
use neco_atproto_server_core::http_host::WebSocket;
use neco_atproto_sync::decode::RawFrameKind;
use neco_atproto_sync::error::SyncError;
use neco_atproto_sync::helper::SubscribeReposKind;
use neco_atproto_sync::{
    build_error_frame, build_raw_frame, encode_commit_event, repo_event_to_wire, EventBus,
    EventChannel, EventChannelError, EventReceiver, ReplayClassification, SubscribeReposFrame,
};

use crate::core::PdsEventBus;

#[derive(Debug)]
pub enum FirehoseFailure {
    Replay {
        source: ServerFailure,
        error_frame: Option<Box<FirehoseFailure>>,
    },
    Frame {
        source: SyncError,
    },
    Send {
        source: std::io::Error,
    },
    Channel {
        source: EventChannelError,
    },
}

impl std::fmt::Display for FirehoseFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Replay {
                source,
                error_frame: Some(frame_error),
            } => write!(
                f,
                "firehose replay failed: {source} (error frame: {frame_error})"
            ),
            Self::Replay {
                source,
                error_frame: None,
            } => write!(f, "firehose replay failed: {source}"),
            Self::Frame { source } => write!(f, "firehose frame encode failed: {source}"),
            Self::Send { source } => write!(f, "firehose frame send failed: {source}"),
            Self::Channel { source } => write!(f, "firehose event channel failed: {source}"),
        }
    }
}

impl std::error::Error for FirehoseFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Replay { source, .. } => Some(source),
            Self::Frame { source } => Some(source),
            Self::Send { source } => Some(source),
            Self::Channel { source } => Some(source),
        }
    }
}

pub type EventDeliveryAuthorizer = Arc<dyn Fn(&SubscribeReposFrame) -> bool + Send + Sync>;
pub type ReplaySource =
    Arc<dyn Fn(u64) -> Result<ReplayClassification, ServerFailure> + Send + Sync>;

pub fn parse_repo_did(repo: &str) -> Result<Did, ServerFailure> {
    Did::new(repo.to_owned()).map_err(|cause| {
        ServerFailure::new("parse_repo_did", "invalid did from commit hook")
            .with_subject(repo)
            .with_source(cause)
    })
}

/// seq + payload bytes から `SubscribeReposFrame` を組み立てる純粋変換。
pub fn build_firehose_frame(seq: u64, payload: Vec<u8>) -> SubscribeReposFrame {
    SubscribeReposFrame {
        seq,
        kind: SubscribeReposKind::Commit,
        payload,
    }
}

pub fn build_account_firehose_frame(seq: u64, payload: Vec<u8>) -> SubscribeReposFrame {
    SubscribeReposFrame {
        seq,
        kind: SubscribeReposKind::Account,
        payload,
    }
}

pub fn build_identity_firehose_frame(seq: u64, payload: Vec<u8>) -> SubscribeReposFrame {
    SubscribeReposFrame {
        seq,
        kind: SubscribeReposKind::Identity,
        payload,
    }
}

pub(crate) fn classify_replay(
    core: &crate::core::PdsCore,
    cursor: u64,
) -> Result<ReplayClassification, ServerFailure> {
    let events = core
        .store
        .read(|view| {
            let latest = view.last_seq()?;
            if cursor > latest {
                return Ok(None);
            }
            view.list_events_since(cursor, usize::MAX).map(Some)
        })
        .map_err(|error| {
            ServerFailure::new("classify_replay", "persistent state lock failed").with_source(error)
        })?
        .map_err(|error| {
            ServerFailure::new("classify_replay", "durable events lookup failed").with_source(error)
        })?;
    let Some(events) = events else {
        return Ok(ReplayClassification::Future);
    };
    durable_event_frames_since(&events, cursor).map(ReplayClassification::Within)
}

#[cfg(feature = "test-fixtures")]
pub fn durable_event_frames_since(
    events: &[crate::persistent_state::DurableEvent],
    cursor: u64,
) -> Result<Vec<SubscribeReposFrame>, ServerFailure> {
    durable_event_frames_since_inner(events, cursor)
}

#[cfg(not(feature = "test-fixtures"))]
pub(crate) fn durable_event_frames_since(
    events: &[crate::persistent_state::DurableEvent],
    cursor: u64,
) -> Result<Vec<SubscribeReposFrame>, ServerFailure> {
    durable_event_frames_since_inner(events, cursor)
}

fn durable_event_frames_since_inner(
    events: &[crate::persistent_state::DurableEvent],
    cursor: u64,
) -> Result<Vec<SubscribeReposFrame>, ServerFailure> {
    events
        .iter()
        .filter(|event| event.cursor() > cursor)
        .map(durable_frame)
        .collect()
}

fn durable_frame(
    event: &crate::persistent_state::DurableEvent,
) -> Result<SubscribeReposFrame, ServerFailure> {
    match event.kind() {
        "#account" => Ok(build_account_firehose_frame(
            event.cursor(),
            event.payload().to_vec(),
        )),
        "#identity" => Ok(build_identity_firehose_frame(
            event.cursor(),
            event.payload().to_vec(),
        )),
        "#commit" | "#sync" => {
            let archive =
                neco_atproto_repo::CarArchive::from_bytes(event.payload()).map_err(|error| {
                    ServerFailure::new("durable_frame", "durable commit CAR decoding failed")
                        .with_source(error)
                })?;
            let commit_cid = archive.roots().first().cloned().ok_or_else(|| {
                ServerFailure::new("durable_frame", "durable commit CAR root is absent")
            })?;
            let commit_bytes = archive
                .blockstore()
                .read_block(&commit_cid)
                .map_err(|error| {
                    ServerFailure::new("durable_frame", "durable commit block reading failed")
                        .with_source(error)
                })?
                .ok_or_else(|| {
                    ServerFailure::new("durable_frame", "durable commit block is absent")
                })?;
            let commit = neco_atproto_repo::CommitData::decode(&commit_bytes).map_err(|error| {
                ServerFailure::new("durable_frame", "durable commit decoding failed")
                    .with_source(error)
            })?;
            let did = Did::new(commit.did().as_str()).map_err(|error| {
                ServerFailure::new("durable_frame", "invalid commit DID").with_source(error)
            })?;
            let repository_event = CommitEvent {
                commit_cid,
                prev: commit.prev().cloned(),
                commit,
                ops: event.repository_ops().map_err(|error| {
                    ServerFailure::new("durable_frame", "durable repository ops decoding failed")
                        .with_source(error)
                })?,
            };
            let wire = repo_event_to_wire(
                &did,
                event.cursor(),
                &repository_event,
                event.payload().to_vec(),
                event.sequenced_at(),
            );
            if event.kind() == "#sync" {
                let wire = neco_atproto_sync::producer::repo_sync_to_wire(
                    &did,
                    event.cursor(),
                    &repository_event,
                    event.payload().to_vec(),
                    event.sequenced_at(),
                )
                .map_err(|error| {
                    ServerFailure::new("durable_frame", "durable sync wire encoding failed")
                        .with_source(error)
                })?;
                let payload =
                    neco_atproto_sync::encode::encode_sync_event(&wire).map_err(|error| {
                        ServerFailure::new("durable_frame", "durable sync event encoding failed")
                            .with_source(error)
                    })?;
                return Ok(SubscribeReposFrame {
                    seq: event.cursor(),
                    kind: SubscribeReposKind::Sync,
                    payload,
                });
            }
            let payload = encode_commit_event(&wire).map_err(|error| {
                ServerFailure::new("durable_frame", "durable commit event encoding failed")
                    .with_source(error)
            })?;
            Ok(build_firehose_frame(event.cursor(), payload))
        }
        kind => Err(
            ServerFailure::new("durable_frame", "unsupported durable event kind")
                .with_subject(kind),
        ),
    }
}

/// firehose の event bus を保持する adapter。
/// `CommitHook` として注入され、`on_commit` で bus に publish する。
pub struct FirehoseAdapter {
    bus: Arc<PdsEventBus>,
}

impl FirehoseAdapter {
    pub fn new(bus: Arc<PdsEventBus>) -> Self {
        Self { bus }
    }

    pub fn bus(&self) -> &Arc<PdsEventBus> {
        &self.bus
    }
}

impl CommitHook for FirehoseAdapter {
    fn identity(&self) -> &str {
        "repository-firehose"
    }
    fn on_commit(
        &mut self,
        repo: &str,
        event: &CommitEvent,
        store: &dyn BlockStore,
    ) -> Result<(), neco_atproto_repo::HookFailure> {
        let repo_did = Did::new(repo).map_err(|cause| {
            neco_atproto_repo::HookFailure::new(
                "firehose DID",
                repo,
                &event.commit_cid,
                None,
                cause,
            )
        })?;
        let blocks =
            neco_atproto_repo::build_diff_car(store, event.prev.as_ref(), &event.commit_cid)
                .map_err(|cause| {
                    neco_atproto_repo::HookFailure::new(
                        "firehose diff CAR",
                        repo,
                        &event.commit_cid,
                        None,
                        cause,
                    )
                })?;
        self.bus
            .publish_commit(|seq| {
                let sequenced_at =
                    neco_atproto_sync::producer::sequence_time().map_err(|cause| {
                        neco_atproto_sync::error::SyncError::SequencingClock {
                            before_epoch: cause.duration(),
                        }
                    })?;
                let wire_event = repo_event_to_wire(&repo_did, seq, event, blocks, &sequenced_at);
                let payload = encode_commit_event(&wire_event)?;
                Ok(build_firehose_frame(seq, payload))
            })
            .map_err(|cause| {
                neco_atproto_repo::HookFailure::new(
                    "firehose frame publication",
                    repo,
                    &event.commit_cid,
                    None,
                    cause,
                )
            })?;
        Ok(())
    }
}

/// `com.atproto.sync.subscribeRepos` の受信ループを処理する。
/// subscribe から cursor リプレイ、live loop の順で処理し、切断時はエラーフレームを送る。
pub async fn run_session<C>(
    socket: WebSocket,
    bus: Arc<EventBus<C>>,
    cursor: Option<u64>,
    authorizer: EventDeliveryAuthorizer,
    replay_source: ReplaySource,
) -> Result<(), FirehoseFailure>
where
    C: EventChannel<SubscribeReposFrame> + 'static,
{
    let rx = bus.subscribe();
    drop(bus);
    run_session_with_receiver(socket, rx, cursor, authorizer, replay_source).await
}

pub(crate) async fn run_session_with_receiver<R>(
    mut socket: WebSocket,
    mut rx: R,
    cursor: Option<u64>,
    authorizer: EventDeliveryAuthorizer,
    replay_source: ReplaySource,
) -> Result<(), FirehoseFailure>
where
    R: EventReceiver<SubscribeReposFrame>,
{
    let mut delivered = cursor.unwrap_or(0);
    if let Some(c) = cursor {
        let classification = match replay_source(c) {
            Ok(classification) => classification,
            Err(source) => {
                let message = source.to_string();
                let mut error_frame = None;
                if let Err(frame_error) =
                    send_ws_error(&mut socket, "InternalError", Some(&message)).await
                {
                    error_frame = Some(Box::new(frame_error));
                }
                return Err(FirehoseFailure::Replay {
                    source,
                    error_frame,
                });
            }
        };
        let frames = match classification {
            ReplayClassification::Future => {
                send_ws_error(
                    &mut socket,
                    "FutureCursor",
                    Some("cursor is ahead of the event log"),
                )
                .await?;
                return Ok(());
            }
            ReplayClassification::Within(frames) => frames,
            ReplayClassification::Outdated(frames) => {
                send_outdated_info(&mut socket).await?;
                frames
            }
        };
        for frame in frames {
            delivered = delivered.max(frame.seq);
            if frame_is_authorized(&frame, &authorizer) {
                send_ws_frame(&mut socket, &frame).await?;
            }
        }
    }

    loop {
        match rx.recv().await {
            Ok(frame) => {
                if frame.seq <= delivered {
                    continue;
                }
                delivered = frame.seq;
                if frame_is_authorized(&frame, &authorizer) {
                    send_ws_frame(&mut socket, &frame).await?;
                }
            }
            Err(EventChannelError::Closed) => return Ok(()),
            Err(source @ EventChannelError::Lagged(_)) => {
                send_ws_error(&mut socket, "ConsumerTooSlow", Some("subscriber lagged")).await?;
                return Err(FirehoseFailure::Channel { source });
            }
            Err(
                source @ (EventChannelError::SequenceMismatch { .. } | EventChannelError::Poisoned),
            ) => return Err(FirehoseFailure::Channel { source }),
        }
    }
}

fn frame_is_authorized(frame: &SubscribeReposFrame, authorizer: &EventDeliveryAuthorizer) -> bool {
    authorizer(frame)
}

pub(crate) fn authorize_persistent_event_delivery(
    core: &crate::core::PdsCore,
    frame: &SubscribeReposFrame,
) -> bool {
    use neco_atproto_sync::decode::{RawFrame, SyncEvent};
    match SyncEvent::decode(RawFrame::new(
        RawFrameKind::Message(frame.kind),
        frame.payload.clone(),
    )) {
        Ok(SyncEvent::Commit(event)) => {
            crate::account::authorize_persistent_public_sync(core, event.repo()).is_ok()
        }
        Ok(SyncEvent::Sync(event)) => {
            crate::account::authorize_persistent_public_sync(core, event.did()).is_ok()
        }
        Ok(SyncEvent::Identity(event)) => {
            crate::account::authorize_persistent_public_sync(core, event.did()).is_ok()
        }
        Ok(SyncEvent::Account(account)) => {
            enum AccountReplayCheck {
                Missing,
                ActiveSeed,
                TransitionVerified(bool),
            }
            let Ok(check) = core.store.read(|view| {
                let Ok(Some(event)) = view.get_event_by_seq(frame.seq) else {
                    return AccountReplayCheck::Missing;
                };
                if event.payload() != frame.payload {
                    return AccountReplayCheck::Missing;
                }
                if account.active()
                    && event.subject_revision() == "1"
                    && matches!(
                        event.proof(),
                        neco_atproto_sync::DurableEventProof::Account(_)
                    )
                    && event.validate().is_ok()
                {
                    return AccountReplayCheck::ActiveSeed;
                }
                let Ok(event_identity) = event.identity() else {
                    return AccountReplayCheck::Missing;
                };
                let Ok(entries) =
                    view.list_kv(crate::storage_ports::TABLE_ACCOUNT_TRANSITION_RECEIPTS)
                else {
                    return AccountReplayCheck::Missing;
                };
                let verified = entries.into_iter().any(|(_, raw)| {
                    let Ok(receipt) =
                        serde_json::from_slice::<crate::account::AccountTransitionReceipt>(&raw)
                    else {
                        return false;
                    };
                    receipt
                        .publication_event_identity()
                        .is_some_and(|identity| identity == event_identity)
                        && receipt.verify_publication(&event).is_ok()
                });
                AccountReplayCheck::TransitionVerified(verified)
            }) else {
                return false;
            };
            match check {
                AccountReplayCheck::Missing => false,
                AccountReplayCheck::ActiveSeed => {
                    crate::account::authorize_persistent_public_sync(core, account.did()).is_ok()
                }
                AccountReplayCheck::TransitionVerified(verified) => verified,
            }
        }
        Ok(SyncEvent::Info(_)) => true,
        Err(_) => false,
    }
}

pub(crate) async fn send_ws_frame_with<F>(
    socket: &mut WebSocket,
    frame: &SubscribeReposFrame,
    encode: F,
) -> Result<(), FirehoseFailure>
where
    F: FnOnce(RawFrameKind, Vec<u8>) -> Result<Vec<u8>, SyncError>,
{
    let bytes = encode(RawFrameKind::Message(frame.kind), frame.payload.clone())
        .map_err(|source| FirehoseFailure::Frame { source })?;
    socket
        .send(neco_atproto_server_core::http_host::WebSocketMessage::binary(bytes))
        .await
        .map_err(|source| FirehoseFailure::Send { source })
}

async fn send_ws_frame(
    socket: &mut WebSocket,
    frame: &SubscribeReposFrame,
) -> Result<(), FirehoseFailure> {
    send_ws_frame_with(socket, frame, build_raw_frame).await
}

pub(crate) async fn send_ws_error_with<F>(
    socket: &mut WebSocket,
    name: &str,
    message: Option<&str>,
    encode: F,
) -> Result<(), FirehoseFailure>
where
    F: FnOnce(&str, Option<&str>) -> Result<Vec<u8>, SyncError>,
{
    let bytes = encode(name, message).map_err(|source| FirehoseFailure::Frame { source })?;
    socket
        .send(neco_atproto_server_core::http_host::WebSocketMessage::binary(bytes))
        .await
        .map_err(|source| FirehoseFailure::Send { source })
}

async fn send_ws_error(
    socket: &mut WebSocket,
    name: &str,
    message: Option<&str>,
) -> Result<(), FirehoseFailure> {
    send_ws_error_with(socket, name, message, build_error_frame).await
}

pub(crate) async fn send_outdated_info_with<F>(
    socket: &mut WebSocket,
    encode: F,
) -> Result<(), FirehoseFailure>
where
    F: FnOnce(&str, Option<&str>) -> Result<Vec<u8>, SyncError>,
{
    let payload = encode(
        "OutdatedCursor",
        Some("Requested cursor exceeded limit. Possibly missing events"),
    )
    .map_err(|source| FirehoseFailure::Frame { source })?;
    send_ws_frame(
        socket,
        &SubscribeReposFrame {
            seq: 0,
            kind: SubscribeReposKind::Info,
            payload,
        },
    )
    .await
}

async fn send_outdated_info(socket: &mut WebSocket) -> Result<(), FirehoseFailure> {
    send_outdated_info_with(socket, neco_atproto_sync::encode::encode_info).await
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::future::Future;
    use std::sync::Arc;
    use std::task::{Context, Poll, Wake, Waker};
    use std::time::Duration;

    use neco_atproto_server_core::context::ServerFailure;
    use neco_atproto_server_core::http_host::{
        any, serve_until_stopped, App, Request, WebSocket, WebSocketMessage, WebSocketUpgrade,
    };
    use neco_atproto_sync::error::SyncError;
    use neco_atproto_sync::helper::SubscribeReposKind;
    use neco_atproto_sync::{EventChannelError, EventReceiver, SubscribeReposFrame};

    use super::{
        run_session_with_receiver, send_ws_frame, send_ws_frame_with, EventDeliveryAuthorizer,
        FirehoseFailure, ReplaySource,
    };

    fn block_on<F: Future>(future: F) -> F::Output {
        struct ThreadWaker(std::thread::Thread);
        impl Wake for ThreadWaker {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
        let mut future = std::pin::pin!(future);
        let mut context = Context::from_waker(&waker);
        loop {
            match future.as_mut().poll(&mut context) {
                Poll::Ready(value) => return value,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    async fn closed_websocket() -> WebSocket {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ws test listener");
        let addr = listener.local_addr().expect("ws test addr");
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let (tx, rx) = std::sync::mpsc::channel();
        let app = App::new(()).route(
            "/ws",
            any(move |req: Request, _state: ()| {
                let tx = tx.clone();
                async move {
                    let ws = WebSocketUpgrade::from_request(&req).expect("ws upgrade");
                    ws.on_upgrade(move |socket| async move {
                        let _ = tx.send(socket);
                        Ok::<(), std::convert::Infallible>(())
                    })
                }
            }),
        );
        let handle = std::thread::spawn(move || {
            serve_until_stopped(
                listener,
                app,
                server_stop,
                crate::stderr_connection_failure_sink(),
            )
        });

        let mut client = std::net::TcpStream::connect(addr).expect("connect ws test");
        write!(
            client,
            "GET /ws HTTP/1.1\r\nHost: {addr}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        .expect("write upgrade");
        let mut response = [0u8; 256];
        let _ = client.read(&mut response).expect("read 101");
        let mut socket = rx.recv_timeout(Duration::from_secs(3)).expect("ws socket");
        let _ = client.shutdown(std::net::Shutdown::Both);
        drop(client);
        stop.store(true, Ordering::Release);
        let _ = handle.join();
        for _ in 0..32 {
            if socket.send(WebSocketMessage::binary(vec![])).await.is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        socket
    }

    struct FailingReceiver {
        error: Option<EventChannelError>,
    }

    impl EventReceiver<SubscribeReposFrame> for FailingReceiver {
        async fn recv(&mut self) -> Result<SubscribeReposFrame, EventChannelError> {
            Err(self.error.take().unwrap_or(EventChannelError::Closed))
        }
    }

    #[test]
    fn firehose_send_frame_failure_keeps_io_source() {
        block_on(async {
            let mut socket = closed_websocket().await;
            let frame = SubscribeReposFrame {
                seq: 1,
                kind: SubscribeReposKind::Identity,
                payload: vec![1, 2, 3],
            };
            let err = send_ws_frame(&mut socket, &frame)
                .await
                .expect_err("closed socket must fail send_ws_frame");
            assert!(matches!(err, FirehoseFailure::Send { .. }));
            assert!(err
                .source()
                .and_then(|source| source.downcast_ref::<std::io::Error>())
                .is_some());
        });
    }

    #[test]
    fn firehose_frame_build_failure_keeps_sync_source() {
        block_on(async {
            let mut socket = closed_websocket().await;
            let frame = SubscribeReposFrame {
                seq: 1,
                kind: SubscribeReposKind::Identity,
                payload: vec![1, 2, 3],
            };
            let err = send_ws_frame_with(&mut socket, &frame, |_kind, _payload| {
                Err(SyncError::Decode("frame build failed"))
            })
            .await
            .expect_err("injected encoder failure must fail");
            assert!(matches!(err, FirehoseFailure::Frame { .. }));
            assert!(err
                .source()
                .and_then(|source| source.downcast_ref::<SyncError>())
                .is_some());
        });
    }

    #[test]
    fn firehose_replay_failure_keeps_source() {
        block_on(async {
            let socket = closed_websocket().await;
            let rx = FailingReceiver { error: None };
            let authorizer: EventDeliveryAuthorizer = Arc::new(|_| true);
            let replay_source: ReplaySource =
                Arc::new(|_cursor| Err(ServerFailure::new("test_replay", "replay lookup failed")));
            let err = run_session_with_receiver(socket, rx, Some(1), authorizer, replay_source)
                .await
                .expect_err("replay source error must fail session");
            assert!(matches!(err, FirehoseFailure::Replay { .. }));
            assert!(err
                .source()
                .and_then(|source| source.downcast_ref::<ServerFailure>())
                .is_some_and(|failure| failure.condition() == "replay lookup failed"));
        });
    }

    #[test]
    fn firehose_channel_failure_keeps_channel_source() {
        block_on(async {
            let socket = closed_websocket().await;
            let rx = FailingReceiver {
                error: Some(EventChannelError::SequenceMismatch {
                    expected: 1,
                    actual: 2,
                }),
            };
            let authorizer: EventDeliveryAuthorizer = Arc::new(|_| true);
            let replay_source: ReplaySource =
                Arc::new(|_cursor| Ok(neco_atproto_sync::ReplayClassification::Within(vec![])));
            let err = run_session_with_receiver(socket, rx, None, authorizer, replay_source)
                .await
                .expect_err("channel failure must fail session");
            assert!(matches!(err, FirehoseFailure::Channel { .. }));
            assert!(err
                .source()
                .and_then(|source| source.downcast_ref::<EventChannelError>())
                .is_some_and(|channel_err| matches!(
                    channel_err,
                    EventChannelError::SequenceMismatch {
                        expected: 1,
                        actual: 2
                    }
                )));
        });
    }
}
