use std::sync::Arc;

use neco_atproto_server_core::http_host::{WebSocket, WebSocketMessage};
use neco_atproto_sync::decode::RawFrameKind;
use neco_atproto_sync::{
    build_error_frame, build_raw_frame, EventChannelError, EventReceiver, ReplayClassification,
    SubscribeReposFrame,
};

use crate::state::BgsEventBus;

pub async fn run(mut socket: WebSocket, bus: Arc<BgsEventBus>, cursor: Option<u64>) {
    let mut rx = bus.subscribe();

    let mut delivered = cursor.unwrap_or(0);
    if let Some(cursor) = cursor {
        let frames = match bus.classify_replay(cursor) {
            Ok(ReplayClassification::Within(frames)) => frames,
            Ok(ReplayClassification::Outdated(frames)) => {
                let payload = match neco_atproto_sync::encode::encode_info(
                    "OutdatedCursor",
                    Some("Requested cursor exceeded limit. Possibly missing events"),
                ) {
                    Ok(payload) => payload,
                    Err(_) => return,
                };
                let info = SubscribeReposFrame {
                    seq: 0,
                    kind: neco_atproto_sync::helper::SubscribeReposKind::Info,
                    payload,
                };
                if send_frame(&mut socket, &info).await.is_err() {
                    return;
                }
                frames
            }
            Ok(ReplayClassification::Future) => {
                let _ = send_error_frame(
                    &mut socket,
                    "FutureCursor",
                    Some("cursor is ahead of the event log"),
                )
                .await;
                return;
            }
            Err(error) => {
                let _ =
                    send_error_frame(&mut socket, "InternalError", Some(&error.to_string())).await;
                return;
            }
        };
        for frame in frames {
            delivered = delivered.max(frame.seq);
            if send_frame(&mut socket, &frame).await.is_err() {
                return;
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
                if send_frame(&mut socket, &frame).await.is_err() {
                    return;
                }
            }
            Err(EventChannelError::Closed) => return,
            Err(EventChannelError::Lagged(_)) => {
                let _ = send_error_frame(
                    &mut socket,
                    "ConsumerTooSlow",
                    Some("subscriber lagged behind ringbuffer"),
                )
                .await;
                return;
            }
            Err(EventChannelError::SequenceMismatch { .. } | EventChannelError::Poisoned) => return,
        }
    }
}

async fn send_frame(socket: &mut WebSocket, frame: &SubscribeReposFrame) -> Result<(), ()> {
    let bytes = match build_raw_frame(RawFrameKind::Message(frame.kind), frame.payload.clone()) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(()),
    };

    socket
        .send(WebSocketMessage::binary(bytes))
        .await
        .map_err(|_| ())
}

async fn send_error_frame(
    socket: &mut WebSocket,
    name: &str,
    message: Option<&str>,
) -> Result<(), ()> {
    let bytes = match build_error_frame(name, message) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(()),
    };

    socket
        .send(WebSocketMessage::binary(bytes))
        .await
        .map_err(|_| ())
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
            let _ = app.serve(addr);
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
}
