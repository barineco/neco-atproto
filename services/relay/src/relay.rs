use std::sync::Arc;

use neco_atproto_server_core::http_host::{WebSocket, WebSocketMessage};
use neco_atproto_sync::decode::RawFrameKind;
use neco_atproto_sync::error::SyncError;
use neco_atproto_sync::{
    build_error_frame, build_raw_frame, EventBusError, EventChannelError, EventReceiver,
    ReplayClassification, SubscribeReposFrame,
};

use crate::error::RelayFailure;
use crate::state::BgsEventBus;

pub(crate) fn outdated_info_frame_with<F>(encode: F) -> Result<SubscribeReposFrame, RelayFailure>
where
    F: FnOnce(&str, Option<&str>) -> Result<Vec<u8>, SyncError>,
{
    let payload = encode(
        "OutdatedCursor",
        Some("Requested cursor exceeded limit. Possibly missing events"),
    )
    .map_err(|source| RelayFailure::Frame { source })?;
    Ok(SubscribeReposFrame {
        seq: 0,
        kind: neco_atproto_sync::helper::SubscribeReposKind::Info,
        payload,
    })
}

fn outdated_info_frame() -> Result<SubscribeReposFrame, RelayFailure> {
    outdated_info_frame_with(neco_atproto_sync::encode::encode_info)
}

pub(crate) fn replay_failure(
    source: EventBusError,
    error_frame: Option<RelayFailure>,
) -> RelayFailure {
    RelayFailure::Replay {
        source,
        error_frame: error_frame.map(Box::new),
    }
}

pub(crate) fn channel_failure(source: EventChannelError) -> RelayFailure {
    RelayFailure::Channel { source }
}

pub async fn run(
    mut socket: WebSocket,
    bus: Arc<BgsEventBus>,
    cursor: Option<u64>,
) -> Result<(), RelayFailure> {
    let mut rx = bus.subscribe();

    let mut delivered = cursor.unwrap_or(0);
    if let Some(cursor) = cursor {
        let frames = match bus.classify_replay(cursor) {
            Ok(ReplayClassification::Within(frames)) => frames,
            Ok(ReplayClassification::Outdated(frames)) => {
                let info = outdated_info_frame()?;
                send_frame(&mut socket, &info).await?;
                frames
            }
            Ok(ReplayClassification::Future) => {
                send_error_frame(
                    &mut socket,
                    "FutureCursor",
                    Some("cursor is ahead of the event log"),
                )
                .await?;
                return Ok(());
            }
            Err(error) => {
                let mut error_frame = None;
                if let Err(frame_error) =
                    send_error_frame(&mut socket, "InternalError", Some(&error.to_string())).await
                {
                    error_frame = Some(frame_error);
                }
                return Err(replay_failure(error, error_frame));
            }
        };
        for frame in frames {
            delivered = delivered.max(frame.seq);
            send_frame(&mut socket, &frame).await?;
        }
    }

    loop {
        match rx.recv().await {
            Ok(frame) => {
                if frame.seq <= delivered {
                    continue;
                }
                delivered = frame.seq;
                send_frame(&mut socket, &frame).await?;
            }
            Err(EventChannelError::Closed) => return Ok(()),
            Err(error @ EventChannelError::Lagged(_)) => {
                send_error_frame(
                    &mut socket,
                    "ConsumerTooSlow",
                    Some("subscriber lagged behind ringbuffer"),
                )
                .await?;
                return Err(channel_failure(error));
            }
            Err(
                error @ (EventChannelError::SequenceMismatch { .. } | EventChannelError::Poisoned),
            ) => return Err(channel_failure(error)),
        }
    }
}

pub(crate) async fn send_frame_with<F>(
    socket: &mut WebSocket,
    frame: &SubscribeReposFrame,
    encode: F,
) -> Result<(), RelayFailure>
where
    F: FnOnce(RawFrameKind, Vec<u8>) -> Result<Vec<u8>, SyncError>,
{
    let bytes = encode(RawFrameKind::Message(frame.kind), frame.payload.clone())
        .map_err(|source| RelayFailure::Frame { source })?;

    socket
        .send(WebSocketMessage::binary(bytes))
        .await
        .map_err(|source| RelayFailure::Send { source })
}

async fn send_frame(
    socket: &mut WebSocket,
    frame: &SubscribeReposFrame,
) -> Result<(), RelayFailure> {
    send_frame_with(socket, frame, build_raw_frame).await
}

pub(crate) async fn send_error_frame_with<F>(
    socket: &mut WebSocket,
    name: &str,
    message: Option<&str>,
    encode: F,
) -> Result<(), RelayFailure>
where
    F: FnOnce(&str, Option<&str>) -> Result<Vec<u8>, SyncError>,
{
    let bytes = encode(name, message).map_err(|source| RelayFailure::Frame { source })?;

    socket
        .send(WebSocketMessage::binary(bytes))
        .await
        .map_err(|source| RelayFailure::Send { source })
}

async fn send_error_frame(
    socket: &mut WebSocket,
    name: &str,
    message: Option<&str>,
) -> Result<(), RelayFailure> {
    send_error_frame_with(socket, name, message, build_error_frame).await
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use futures_util::StreamExt;
    use neco_atproto_sync::decode::{split_frame, RawFrameKind, SyncEvent};
    use neco_atproto_sync::helper::SubscribeReposKind;
    use neco_atproto_sync::SubscribeReposFrame;
    use neco_cbor::{encode_dag, CborValue};
    use tokio::time::{sleep, Duration};
    use tokio_tungstenite::tungstenite::Message;

    use crate::BgsBuilder;

    struct TestServer {
        ws_url: String,
        _task: std::thread::JoinHandle<()>,
    }

    async fn spawn_app(builder: &BgsBuilder) -> (TestServer, Arc<crate::BgsState>) {
        let (app, state) = builder.build_app_with_state();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind test port");
        let addr = listener.local_addr().expect("local addr");
        drop(listener);

        let task = std::thread::spawn(move || {
            let _ = app.serve(addr, crate::stderr_connection_failure_sink());
        });

        let client = reqwest::Client::new();
        let base_url = format!("http://{addr}");
        let ws_url = format!("ws://{addr}");
        for _ in 0..20 {
            if client
                .get(format!("{base_url}/xrpc/com.atproto.sync.subscribeRepos"))
                .send()
                .await
                .is_ok()
            {
                return (
                    TestServer {
                        ws_url,
                        _task: task,
                    },
                    state,
                );
            }
            sleep(Duration::from_millis(20)).await;
        }

        panic!("test server did not start");
    }

    #[tokio::test]
    async fn relay_replays_then_streams_live_frames() {
        let builder = BgsBuilder::new(crate::test_request());
        let (server, state) = spawn_app(&builder).await;
        let bus = state.event_bus().clone();

        bus.publish(|seq| SubscribeReposFrame {
            seq,
            kind: SubscribeReposKind::Identity,
            payload: encode_identity_payload(seq),
        })
        .expect("publish replay frame");

        let (mut ws, _) = tokio_tungstenite::connect_async(format!(
            "{}/xrpc/com.atproto.sync.subscribeRepos?cursor=0",
            server.ws_url
        ))
        .await
        .expect("connect ws");

        let replay = ws
            .next()
            .await
            .expect("replay frame")
            .expect("replay message");
        let replay_seq = decode_identity_seq(replay);

        bus.publish(|seq| SubscribeReposFrame {
            seq,
            kind: SubscribeReposKind::Identity,
            payload: encode_identity_payload(seq),
        })
        .expect("publish live frame");

        let live = ws.next().await.expect("live frame").expect("live message");
        let live_seq = decode_identity_seq(live);

        assert_eq!(replay_seq, 1);
        assert_eq!(live_seq, 2);
    }

    #[tokio::test]
    async fn relay_rejects_future_cursor() {
        let builder = BgsBuilder::new(crate::test_request());
        let (server, _state) = spawn_app(&builder).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(format!(
            "{}/xrpc/com.atproto.sync.subscribeRepos?cursor=1",
            server.ws_url
        ))
        .await
        .expect("connect");
        let Message::Binary(bytes) = ws.next().await.unwrap().unwrap() else {
            panic!("expected error frame");
        };
        let raw = split_frame(&bytes).expect("split error");
        assert!(
            matches!(SyncEvent::decode(raw), Err(neco_atproto_sync::error::SyncError::Protocol { name, .. }) if name == "FutureCursor")
        );
    }

    #[tokio::test]
    async fn relay_outdated_cursor_sends_info_then_retained_frames_then_live() {
        let builder = BgsBuilder::new(crate::test_request()).event_bus_capacity(2);
        let (server, state) = spawn_app(&builder).await;
        let bus = state.event_bus();
        for _ in 0..4 {
            bus.publish(|seq| SubscribeReposFrame {
                seq,
                kind: SubscribeReposKind::Identity,
                payload: encode_identity_payload(seq),
            })
            .unwrap();
        }
        let (mut ws, _) = tokio_tungstenite::connect_async(format!(
            "{}/xrpc/com.atproto.sync.subscribeRepos?cursor=1",
            server.ws_url
        ))
        .await
        .expect("connect");
        let Message::Binary(bytes) = ws.next().await.unwrap().unwrap() else {
            panic!("expected info frame");
        };
        let raw = split_frame(&bytes).expect("split info");
        assert_eq!(raw.kind(), &RawFrameKind::Message(SubscribeReposKind::Info));
        assert_eq!(
            raw.payload(),
            encode_dag(&CborValue::Map(vec![
                (
                    CborValue::Text("name".into()),
                    CborValue::Text("OutdatedCursor".into())
                ),
                (
                    CborValue::Text("message".into()),
                    CborValue::Text(
                        "Requested cursor exceeded limit. Possibly missing events".into()
                    )
                ),
            ]))
            .expect("expected info")
        );
        for seq in [3, 4] {
            assert_eq!(decode_identity_seq(ws.next().await.unwrap().unwrap()), seq);
        }
        bus.publish(|seq| SubscribeReposFrame {
            seq,
            kind: SubscribeReposKind::Identity,
            payload: encode_identity_payload(seq),
        })
        .unwrap();
        assert_eq!(decode_identity_seq(ws.next().await.unwrap().unwrap()), 5);
    }

    fn encode_identity_payload(seq: u64) -> Vec<u8> {
        encode_dag(&CborValue::Map(vec![
            (CborValue::Text("seq".into()), CborValue::Unsigned(seq)),
            (
                CborValue::Text("did".into()),
                CborValue::Text("did:plc:relaytest123".into()),
            ),
            (
                CborValue::Text("time".into()),
                CborValue::Text("2024-01-02T03:04:05Z".into()),
            ),
        ]))
        .expect("encode identity payload")
    }

    fn decode_identity_seq(message: Message) -> u64 {
        let Message::Binary(bytes) = message else {
            panic!("expected binary message");
        };
        let raw = split_frame(&bytes).expect("split_frame");
        match SyncEvent::decode(raw).expect("decode event") {
            SyncEvent::Identity(event) => event.seq().as_u64(),
            other => panic!("expected identity event, got {other:?}"),
        }
    }

    async fn closed_websocket() -> neco_atproto_server_core::http_host::WebSocket {
        use neco_atproto_server_core::http_host::{
            any, serve_until_stopped, App, Request, WebSocketMessage, WebSocketUpgrade,
        };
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
            sleep(Duration::from_millis(5)).await;
        }
        socket
    }

    #[tokio::test]
    async fn send_frame_failure_keeps_io_source() {
        use std::error::Error;
        let mut socket = closed_websocket().await;
        let frame = SubscribeReposFrame {
            seq: 1,
            kind: SubscribeReposKind::Identity,
            payload: encode_identity_payload(1),
        };
        let error = super::send_frame(&mut socket, &frame)
            .await
            .expect_err("closed socket must fail send_frame");
        assert!(matches!(error, crate::error::RelayFailure::Send { .. }));
        assert!(error
            .source()
            .and_then(|source| source.downcast_ref::<std::io::Error>())
            .is_some());
    }

    #[tokio::test]
    async fn send_error_frame_failure_keeps_io_source() {
        use std::error::Error;
        let mut socket = closed_websocket().await;
        let error = super::send_error_frame(&mut socket, "InternalError", Some("boom"))
            .await
            .expect_err("closed socket must fail send_error_frame");
        assert!(matches!(error, crate::error::RelayFailure::Send { .. }));
        assert!(error
            .source()
            .and_then(|source| source.downcast_ref::<std::io::Error>())
            .is_some());
    }

    #[tokio::test]
    async fn send_frame_build_failure_keeps_sync_source() {
        use std::error::Error;
        let mut socket = closed_websocket().await;
        let frame = SubscribeReposFrame {
            seq: 1,
            kind: SubscribeReposKind::Identity,
            payload: encode_identity_payload(1),
        };
        let error = super::send_frame_with(&mut socket, &frame, |_kind, _payload| {
            Err(neco_atproto_sync::error::SyncError::Decode(
                "frame build failed",
            ))
        })
        .await
        .expect_err("injected encoder failure must fail");
        assert!(matches!(error, crate::error::RelayFailure::Frame { .. }));
        assert!(error
            .source()
            .and_then(|source| source.downcast_ref::<neco_atproto_sync::error::SyncError>())
            .is_some());
    }

    #[tokio::test]
    async fn send_error_frame_build_failure_keeps_sync_source() {
        use std::error::Error;
        let mut socket = closed_websocket().await;
        let error = super::send_error_frame_with(
            &mut socket,
            "InternalError",
            Some("msg"),
            |_name, _msg| {
                Err(neco_atproto_sync::error::SyncError::Decode(
                    "error frame build failed",
                ))
            },
        )
        .await
        .expect_err("injected error frame encoder failure must fail");
        assert!(matches!(error, crate::error::RelayFailure::Frame { .. }));
        assert!(error
            .source()
            .and_then(|source| source.downcast_ref::<neco_atproto_sync::error::SyncError>())
            .is_some());
    }

    #[test]
    fn outdated_info_encode_failure_keeps_sync_source() {
        use std::error::Error;
        let error = super::outdated_info_frame_with(|_name, _msg| {
            Err(neco_atproto_sync::error::SyncError::Decode(
                "info encode failed",
            ))
        })
        .expect_err("injected encode_info failure must fail");
        assert!(matches!(error, crate::error::RelayFailure::Frame { .. }));
        assert!(error
            .source()
            .and_then(|source| source.downcast_ref::<neco_atproto_sync::error::SyncError>())
            .is_some());
    }

    #[test]
    fn replay_failure_keeps_bus_source() {
        use std::error::Error;
        let error = super::replay_failure(neco_atproto_sync::EventBusError::HistoryPoisoned, None);
        assert!(matches!(
            error,
            crate::error::RelayFailure::Replay {
                error_frame: None,
                ..
            }
        ));
        assert!(error
            .source()
            .and_then(|source| source.downcast_ref::<neco_atproto_sync::EventBusError>())
            .is_some_and(|bus_err| matches!(
                bus_err,
                neco_atproto_sync::EventBusError::HistoryPoisoned
            )));
    }

    #[test]
    fn channel_end_failure_keeps_channel_source() {
        use std::error::Error;
        let error =
            super::channel_failure(neco_atproto_sync::EventChannelError::SequenceMismatch {
                expected: 1,
                actual: 2,
            });
        assert!(matches!(error, crate::error::RelayFailure::Channel { .. }));
        assert!(error
            .source()
            .and_then(|source| source.downcast_ref::<neco_atproto_sync::EventChannelError>())
            .is_some_and(|chan_err| matches!(
                chan_err,
                neco_atproto_sync::EventChannelError::SequenceMismatch {
                    expected: 1,
                    actual: 2
                }
            )));
    }
}
