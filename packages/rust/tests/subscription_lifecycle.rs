#![allow(clippy::result_large_err)]

use neco_atproto::*;
use neco_atproto_sync::{WebSocketCancellation, WebSocketCondition, WebSocketPhase};
use necoherence::exact_json::JsonValue;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

fn read_upgrade(stream: &mut TcpStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte).unwrap(), 1);
        bytes.push(byte[0]);
    }
    String::from_utf8(bytes).unwrap()
}
fn upgrade(stream: &mut TcpStream) -> String {
    let request = read_upgrade(stream);
    let key = request
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"))
                .map(|(_, value)| value.trim())
        })
        .unwrap();
    let digest = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
    );
    let mut accept = neco_base64::encode_url(digest.as_ref())
        .replace('-', "+")
        .replace('_', "/");
    while !accept.len().is_multiple_of(4) {
        accept.push('=');
    }
    write!(stream,"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").unwrap();
    request
}
fn websocket(op: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x80 | op];
    if payload.len() < 126 {
        bytes.push(payload.len() as u8)
    } else {
        bytes.push(126);
        bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    bytes.extend_from_slice(payload);
    bytes
}
fn send(stream: &mut TcpStream, op: u8, payload: &[u8]) {
    stream.write_all(&websocket(op, payload)).unwrap();
}
fn read_ws(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut header = [0; 2];
    stream.read_exact(&mut header).unwrap();
    let mut length = usize::from(header[1] & 127);
    if length == 126 {
        let mut n = [0; 2];
        stream.read_exact(&mut n).unwrap();
        length = usize::from(u16::from_be_bytes(n));
    }
    let mut mask = [0; 4];
    if header[1] & 128 != 0 {
        stream.read_exact(&mut mask).unwrap();
    }
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).unwrap();
    if header[1] & 128 != 0 {
        for (i, b) in bytes.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    (header[0] & 15, bytes)
}
fn eof(stream: &mut TcpStream) {
    let mut bytes = Vec::new();
    let result = stream.read_to_end(&mut bytes);
    assert!(
        result.is_ok()
            || matches!(
                result.unwrap_err().kind(),
                std::io::ErrorKind::ConnectionReset
            )
    );
}
fn size(major: u8, n: u64) -> Vec<u8> {
    if n < 24 {
        vec![major | n as u8]
    } else if n <= 255 {
        vec![major | 24, n as u8]
    } else if n <= 65535 {
        let mut b = vec![major | 25];
        b.extend_from_slice(&(n as u16).to_be_bytes());
        b
    } else if n <= u32::MAX as u64 {
        let mut b = vec![major | 26];
        b.extend_from_slice(&(n as u32).to_be_bytes());
        b
    } else {
        let mut b = vec![major | 27];
        b.extend_from_slice(&n.to_be_bytes());
        b
    }
}
fn number(n: i128) -> Vec<u8> {
    if n < 0 {
        size(0x20, (-1 - n) as u64)
    } else {
        size(0, n as u64)
    }
}
fn text(s: &str) -> Vec<u8> {
    let mut b = size(0x60, s.len() as u64);
    b.extend_from_slice(s.as_bytes());
    b
}
fn binary(s: &[u8]) -> Vec<u8> {
    let mut b = size(0x40, s.len() as u64);
    b.extend_from_slice(s);
    b
}
fn map(mut fields: Vec<(&str, Vec<u8>)>) -> Vec<u8> {
    fields.sort_by(|a, b| {
        a.0.len()
            .cmp(&b.0.len())
            .then(a.0.as_bytes().cmp(b.0.as_bytes()))
    });
    let mut b = size(0xa0, fields.len() as u64);
    for (key, value) in fields {
        b.extend(text(key));
        b.extend(value);
    }
    b
}
fn array(values: Vec<Vec<u8>>) -> Vec<u8> {
    let mut b = size(0x80, values.len() as u64);
    for v in values {
        b.extend(v);
    }
    b
}
fn frame(op: i128, tag: Option<&str>, payload: Vec<u8>) -> Vec<u8> {
    let mut fields = vec![("op", number(op))];
    if let Some(tag) = tag {
        fields.push(("t", text(tag)));
    }
    let mut b = map(fields);
    b.extend(payload);
    b
}
fn identity(seq: i128) -> Vec<u8> {
    frame(
        1,
        Some("#identity"),
        map(vec![
            ("seq", number(seq)),
            ("did", text("did:plc:issuer")),
            ("time", text("2026-10-14T00:00:00Z")),
            ("future", vec![0xf6]),
        ]),
    )
}
fn request(origin: &str, cursor: Option<JsonValue>) -> SubscriptionRequest {
    Client::new()
        .unwrap()
        .subscription_request(
            SubscriptionEndpoint::development(origin).unwrap(),
            SubscribeReposParameters {
                cursor,
                extras: vec![],
            },
        )
        .unwrap()
}
fn open(request: &SubscriptionRequest) -> Subscription {
    match request
        .open(SubscriptionControl::new(
            WebSocketCancellation::default(),
            Some(Instant::now() + Duration::from_secs(3)),
        ))
        .unwrap()
    {
        SubscriptionOpen::Open(s) => s,
        _ => panic!(),
    }
}
fn delivery(result: SubscriptionReceive) -> SubscriptionDelivery {
    match result {
        SubscriptionReceive::Delivery(d) => d,
        _ => panic!("delivery required"),
    }
}
fn failed(result: Result<SubscriptionReceive, SubscriptionFailure>) -> SubscriptionFailure {
    match result {
        Err(f) => f,
        Ok(_) => panic!("failure required"),
    }
}

#[test]
fn native_payload_retains_full_commit_links_blocks_operations_and_extras() {
    let cid = {
        let mut cid = vec![1, 0x71, 0x12, 0x20];
        cid.extend(neco_sha2::Sha256::digest(&[0xa0]).expect("SHA-256"));
        cid
    };
    let link = || {
        let mut b = vec![0xd8, 42];
        let mut tagged = vec![0];
        tagged.extend(&cid);
        b.extend(binary(&tagged));
        b
    };
    let binary_cid = neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &[0xa0])
        .expect("CID")
        .to_multibase(neco_cid::Base::Base32Lower);
    let root = neco_atproto_core::Cid::new(binary_cid).unwrap();
    let car = neco_atproto_repo::CarArchive::from_blocks(
        vec![root.clone()],
        vec![neco_atproto_repo::CarBlock::new(root, vec![0xa0])],
    )
    .unwrap()
    .to_bytes()
    .unwrap();
    let car_base64 = neco_base64::encode_url(&car)
        .replace('-', "+")
        .replace('_', "/");
    let expected_blocks = JsonValue::Obj(vec![("$bytes".into(), JsonValue::Str(car_base64))]);
    let payload = map(vec![
        ("seq", number(9007199254740993)),
        ("rebase", vec![0xf4]),
        ("tooBig", vec![0xf4]),
        ("repo", text("did:plc:issuer")),
        ("commit", link()),
        ("rev", text("3jzfcijpj2z2a")),
        ("since", vec![0xf6]),
        ("blocks", binary(&car)),
        (
            "ops",
            array(vec![map(vec![
                ("action", text("update")),
                ("path", text("app.bsky.feed.post/key")),
                ("cid", link()),
                ("prev", link()),
            ])]),
        ),
        ("blobs", array(vec![link()])),
        ("prevData", link()),
        ("time", text("2026-10-14T00:00:00Z")),
        ("future", map(vec![("nullable", vec![0xf6])])),
    ]);
    let raw = frame(1, Some("#commit"), payload);
    let expected = raw.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("ws://{}", listener.local_addr().unwrap());
    let peer = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let upgrade = upgrade(&mut s);
        assert!(!upgrade.to_lowercase().contains("authorization:"));
        send(&mut s, 2, &raw);
        eof(&mut s)
    });
    let mut subscription = open(&request(&origin, None));
    let d = delivery(subscription.receive().unwrap());
    assert_eq!(d.raw_bytes, expected);
    assert_eq!(d.sequence.unwrap().as_i64(), 9007199254740993);
    assert!(!d.origins.is_empty());
    let SubscribeReposMessage::com_atproto_sync_subscribeRepos_commit(JsonValue::Obj(ref fields)) =
        d.message
    else {
        panic!()
    };
    assert_eq!(
        fields.iter().find(|(k, _)| k == "blocks").unwrap().1,
        expected_blocks
    );
    for key in ["commit", "ops", "blobs", "since", "prevData", "future"] {
        assert!(fields.iter().any(|(k, _)| k == key));
    }
    let JsonValue::Arr(ops) = &fields.iter().find(|(key, _)| key == "ops").unwrap().1 else {
        panic!()
    };
    let JsonValue::Obj(op) = &ops[0] else {
        panic!()
    };
    assert_eq!(
        op.iter().find(|(key, _)| key == "cid").unwrap().1,
        op.iter().find(|(key, _)| key == "prev").unwrap().1
    );
    assert_eq!(
        fields.iter().find(|(key, _)| key == "commit").unwrap().1,
        fields.iter().find(|(key, _)| key == "prevData").unwrap().1
    );
    assert_eq!(
        fields.iter().find(|(key, _)| key == "since").unwrap().1,
        JsonValue::Null
    );
    assert_eq!(subscription.last_received_cursor(), d.sequence);
    drop(subscription);
    peer.join().unwrap();
}

#[test]
fn info_unknown_frames_and_control_never_advance_received() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("ws://{}", listener.local_addr().unwrap());
    let peer = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        upgrade(&mut s);
        send(&mut s, 9, b"ping");
        let (op, bytes) = read_ws(&mut s);
        assert_eq!((op, bytes), (10, b"ping".to_vec()));
        send(&mut s, 10, b"pong");
        send(
            &mut s,
            2,
            &frame(
                1,
                Some("#info"),
                map(vec![
                    ("name", text("OutdatedCursor")),
                    ("seq", number(9007199254740993)),
                ]),
            ),
        );
        send(&mut s, 2, &frame(2, None, map(vec![])));
        send(&mut s, 2, &frame(1, Some("#future"), map(vec![])));
        send(&mut s, 2, &identity(10));
        let mut close = 1000u16.to_be_bytes().to_vec();
        close.extend(b"peer-secret-reason");
        send(&mut s, 8, &close);
        let (op, _) = read_ws(&mut s);
        assert_eq!(op, 8);
    });
    let mut s = open(&request(&origin, None));
    assert!(matches!(
        s.receive().unwrap(),
        SubscriptionReceive::Control(SubscriptionWebSocketControl::Ping(_))
    ));
    assert!(matches!(
        s.receive().unwrap(),
        SubscriptionReceive::Control(SubscriptionWebSocketControl::Pong(_))
    ));
    let d = delivery(s.receive().unwrap());
    assert!(matches!(
        d.message,
        SubscribeReposMessage::com_atproto_sync_subscribeRepos_info(_)
    ));
    assert_eq!(s.last_received_cursor(), None);
    assert!(matches!(
        s.receive().unwrap(),
        SubscriptionReceive::Ignored { op: 2, .. }
    ));
    assert!(matches!(
        s.receive().unwrap(),
        SubscriptionReceive::Ignored { op: 1, .. }
    ));
    assert_eq!(s.last_received_cursor(), None);
    delivery(s.receive().unwrap());
    assert_eq!(s.last_received_cursor().unwrap().as_i64(), 10);
    let end = s.receive().unwrap();
    assert!(
        matches!(end,SubscriptionReceive::End(SubscriptionEnd::PeerClosed{code:Some(1000),ref reason}) if reason=="peer-secret-reason")
    );
    assert_eq!(s.last_received_cursor().unwrap().as_i64(), 10);
    assert!(matches!(s.receive().unwrap(), SubscriptionReceive::End(_)));
    peer.join().unwrap();
}

#[test]
fn exact_cursor_query_replay_gaps_and_caller_processed_resume() {
    for n in [
        9007199254740991i64,
        9007199254740992,
        9007199254740993,
        i64::MAX,
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("ws://{}", listener.local_addr().unwrap());
        let (tx, rx) = mpsc::channel();
        let peer = thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                tx.send(upgrade(&mut s)).unwrap();
                send(&mut s, 2, &identity(i128::from(n)));
                if n < i64::MAX {
                    send(&mut s, 2, &identity(i128::from(i64::MAX)));
                }
                eof(&mut s);
            }
        });
        let retained = request(&origin, Some(JsonValue::Num(n.into())));
        let mut s = open(&retained);
        assert_eq!(delivery(s.receive().unwrap()).sequence.unwrap().as_i64(), n);
        if n < i64::MAX {
            assert_eq!(
                delivery(s.receive().unwrap()).sequence.unwrap().as_i64(),
                i64::MAX
            );
        }
        let processed = SubscriptionCursor::new(n).unwrap();
        drop(s);
        let resumed = retained.resume(processed).unwrap();
        let mut s = open(&resumed);
        assert_eq!(delivery(s.receive().unwrap()).sequence.unwrap().as_i64(), n);
        drop(s);
        for _ in 0..2 {
            assert!(rx.recv().unwrap().contains(&format!("?cursor={n} ")));
        }
        peer.join().unwrap();
    }
    for value in ["1e3", "9007199254740993.0"] {
        let req = request(
            "ws://127.0.0.1:1",
            Some(necoherence::exact_json::parse_json_text(value).unwrap()),
        );
        assert!(req.upgrade_url().as_str().ends_with(if value == "1e3" {
            "cursor=1000"
        } else {
            "cursor=9007199254740993"
        }));
    }
}

#[test]
fn sequence_invalid_and_nonincreasing_release_with_owned_raw_evidence() {
    for (numbers, condition) in [
        (vec![0], Some(SequenceCondition::Range)),
        (vec![-1], Some(SequenceCondition::Range)),
        (vec![1, 1], Some(SequenceCondition::NonIncreasing)),
        (vec![2, 1], Some(SequenceCondition::NonIncreasing)),
        (vec![i128::from(i64::MAX) + 1], None),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("ws://{}", listener.local_addr().unwrap());
        let expected = identity(*numbers.last().unwrap());
        let peer = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            upgrade(&mut s);
            for n in numbers {
                send(&mut s, 2, &identity(n));
            }
            eof(&mut s)
        });
        let mut s = open(&request(&origin, None));
        if matches!(condition, Some(SequenceCondition::NonIncreasing)) {
            delivery(s.receive().unwrap());
        }
        let last = s.last_received_cursor();
        let f = failed(s.receive());
        if let Some(condition) = condition {
            assert_eq!(f.condition, SubscriptionCondition::Sequence(condition));
        } else {
            assert_eq!(
                f.condition,
                SubscriptionCondition::Sequence(SequenceCondition::Range)
            );
            assert_eq!(f.observed_sequence(), Some(i128::from(i64::MAX) + 1));
            assert!(matches!(
                f.cause(),
                Some(SubscriptionCause::Message(_)) | Some(SubscriptionCause::Frame(_))
            ));
        }
        assert_eq!(f.raw_bytes().unwrap(), expected);
        assert_eq!(s.last_received_cursor(), last);
        assert!(matches!(
            s.receive().unwrap(),
            SubscriptionReceive::End(SubscriptionEnd::Failed)
        ));
        peer.join().unwrap();
    }
}

#[test]
fn all_remote_errors_are_terminal_and_info_remains_delivery() {
    for name in [
        "FutureCursor",
        "ConsumerTooSlow",
        "SourceGenerationMismatch",
        "FutureUnknown",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("ws://{}", listener.local_addr().unwrap());
        let raw = frame(
            -1,
            None,
            map(vec![
                ("error", text(name)),
                ("message", text("remote-secret")),
            ]),
        );
        let expected = raw.clone();
        let peer = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            upgrade(&mut s);
            send(&mut s, 2, &raw);
            eof(&mut s)
        });
        let mut s = open(&request(&origin, None));
        let f = failed(s.receive());
        let Some(SubscriptionCause::Remote(remote)) = f.cause() else {
            panic!()
        };
        assert_eq!(remote.error, name);
        assert_eq!(remote.message.as_deref(), Some("remote-secret"));
        assert_eq!(
            remote.classification,
            if matches!(name, "FutureCursor" | "ConsumerTooSlow") {
                RemoteErrorClassification::Declared
            } else {
                RemoteErrorClassification::Unknown
            }
        );
        assert!(!remote.origin.source.path.is_empty());
        assert_eq!(f.raw_bytes().unwrap(), expected);
        assert!(!format!("{f:?} {f} {:?}", std::error::Error::source(&f)).contains("remote-secret"));
        peer.join().unwrap();
    }
}

#[test]
fn invalid_unknown_cbor_and_text_are_terminal_safe_failures() {
    for text_frame in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("ws://{}", listener.local_addr().unwrap());
        let peer = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            upgrade(&mut s);
            if text_frame {
                send(&mut s, 1, b"text-secret")
            } else {
                send(&mut s, 2, &frame(2, None, vec![0xff]))
            }
            eof(&mut s)
        });
        let mut s = open(&request(&origin, None));
        let f = failed(s.receive());
        assert!(if text_frame {
            f.condition
                == SubscriptionCondition::Transport(WebSocketCondition::UnsupportedTextFrame)
        } else {
            f.condition == SubscriptionCondition::Frame
        });
        assert!(!format!("{f:?} {f}").contains("text-secret"));
        peer.join().unwrap();
    }
}

#[test]
fn idle_partial_bytes_poll_without_advancing_and_explicit_close_is_stable() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("ws://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel::<()>();
    let peer = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        upgrade(&mut s);
        let bytes = websocket(2, &identity(3));
        s.write_all(&bytes[..4]).unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(350)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        s.write_all(&bytes[4..]).unwrap();
        let (op, payload) = read_ws(&mut s);
        assert_eq!(op, 8);
        assert_eq!(payload, 1000u16.to_be_bytes());
        eof(&mut s);
    });
    let mut subscription = open(&request(&origin, None));
    assert_eq!(subscription.last_received_cursor(), None);
    let d = delivery(subscription.receive().unwrap());
    assert_eq!(d.sequence.unwrap().as_i64(), 3);
    let end = subscription.close().unwrap();
    assert_eq!(end, SubscriptionEnd::LocalClosed);
    assert_eq!(subscription.close().unwrap(), end);
    assert!(matches!(
        subscription.receive().unwrap(),
        SubscriptionReceive::End(SubscriptionEnd::LocalClosed)
    ));
    peer.join().unwrap();
    drop(tx);
}

#[test]
fn duplicate_open_retains_first_owner_cancel_and_drop_release_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("ws://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::channel();
    let peer = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        upgrade(&mut s);
        send(&mut s, 2, &identity(4));
        eof(&mut s);
        tx.send(()).unwrap();
    });
    let req = request(&origin, None);
    let control = SubscriptionControl::default();
    let cancel = control.cancellation();
    let SubscriptionOpen::Open(mut first) = req.open(control.clone()).unwrap() else {
        panic!()
    };
    let Err(failure) = req.open(control) else {
        panic!()
    };
    assert_eq!(
        failure.condition,
        SubscriptionCondition::Transport(WebSocketCondition::AlreadyOwned)
    );
    assert_eq!(
        delivery(first.receive().unwrap())
            .sequence
            .unwrap()
            .as_i64(),
        4
    );
    cancel.cancel();
    assert!(matches!(
        first.receive().unwrap(),
        SubscriptionReceive::End(SubscriptionEnd::Cancelled)
    ));
    rx.recv_timeout(Duration::from_secs(2)).unwrap();
    peer.join().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("ws://{}", listener.local_addr().unwrap());
    let peer = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        upgrade(&mut s);
        eof(&mut s);
    });
    let subscription = open(&request(&origin, None));
    drop(subscription);
    peer.join().unwrap();
}

#[test]
fn deadline_idle_receive_and_shutdown_cancel_release_without_cursor() {
    for cancel in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("ws://{}", listener.local_addr().unwrap());
        let (tx, rx) = mpsc::channel();
        let peer = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            upgrade(&mut s);
            eof(&mut s);
        });
        let signal = WebSocketCancellation::default();
        let requested = signal.clone();
        let req = request(&origin, None);
        let worker = thread::spawn(move || {
            let SubscriptionOpen::Open(mut subscription) = req
                .open(SubscriptionControl::new(
                    requested,
                    Some(Instant::now() + Duration::from_millis(250)),
                ))
                .unwrap()
            else {
                panic!()
            };
            tx.send(()).unwrap();
            let result = subscription.receive();
            assert_eq!(subscription.last_received_cursor(), None);
            result
        });
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        if cancel {
            signal.cancel();
        }
        let result = worker.join().unwrap();
        if cancel {
            assert!(matches!(
                result,
                Ok(SubscriptionReceive::End(SubscriptionEnd::Cancelled))
            ))
        } else {
            let f = failed(result);
            assert_eq!(f.condition, SubscriptionCondition::DeadlineExceeded);
            assert_eq!(f.phase, SubscriptionPhase::Transport(WebSocketPhase::Read));
        }
        peer.join().unwrap();
    }
}

#[test]
fn upgrade_rejections_preserve_original_status_headers_body_and_safe_cause() {
    for status in [429, 501, 500, 502, 503, 504] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("ws://{}", listener.local_addr().unwrap());
        let peer = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            read_upgrade(&mut s);
            s.write_all(format!("HTTP/1.1 {status} Failure\r\nRetry-After: 7\r\nContent-Type: text/plain\r\nContent-Length: 18\r\nConnection: close\r\n\r\nremote-secret-body").as_bytes()).unwrap();
        });
        let Err(failure) = request(&origin, None).open(SubscriptionControl::default()) else {
            panic!()
        };
        assert_eq!(
            failure.phase,
            SubscriptionPhase::Transport(WebSocketPhase::Upgrade)
        );
        let Some(SubscriptionCause::Transport(cause)) = failure.cause() else {
            panic!()
        };
        let evidence = cause.http_evidence().unwrap();
        assert_eq!(evidence.status, status);
        assert!(evidence
            .headers
            .iter()
            .any(|(key, value)| key.eq_ignore_ascii_case("retry-after") && value == b"7"));
        assert_eq!(
            evidence.body.as_deref(),
            Some(b"remote-secret-body".as_slice())
        );
        assert!(cause.raw_cause().is_some());
        assert_eq!(
            failure.retry_advice(),
            if status == 501 {
                SubscriptionRetryAdvice::DoNotRetry
            } else {
                SubscriptionRetryAdvice::AfterCallerSelectedDelay
            }
        );
        assert!(!format!(
            "{failure:?} {failure} {:?}",
            std::error::Error::source(&failure)
        )
        .contains("remote-secret"));
        peer.join().unwrap();
    }
}

#[test]
fn abrupt_eof_remains_owned_transport_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("ws://{}", listener.local_addr().unwrap());
    let peer = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        upgrade(&mut s);
    });
    let mut subscription = open(&request(&origin, None));
    let failure = failed(subscription.receive());
    assert!(matches!(
        failure.condition,
        SubscriptionCondition::Transport(_)
    ));
    let Some(SubscriptionCause::Transport(cause)) = failure.cause() else {
        panic!()
    };
    assert!(cause.raw_cause().is_some());
    assert!(matches!(
        subscription.receive().unwrap(),
        SubscriptionReceive::End(SubscriptionEnd::Failed)
    ));
    peer.join().unwrap();
}

#[test]
fn native_sync_account_and_identity_payloads_use_generated_union() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("ws://{}", listener.local_addr().unwrap());
    let sync = frame(
        1,
        Some("#sync"),
        map(vec![
            ("seq", number(1)),
            ("did", text("did:plc:issuer")),
            ("blocks", binary(&[0, 255])),
            ("rev", text("rev")),
            ("time", text("2026-10-14T00:00:00Z")),
        ]),
    );
    let account = frame(
        1,
        Some("#account"),
        map(vec![
            ("seq", number(2)),
            ("did", text("did:plc:issuer")),
            ("active", vec![0xf4]),
            ("status", text("desynchronized")),
            ("time", text("2026-10-14T00:00:00Z")),
        ]),
    );
    let peer = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        upgrade(&mut s);
        send(&mut s, 2, &sync);
        send(&mut s, 2, &account);
        send(&mut s, 2, &identity(3));
        eof(&mut s);
    });
    let mut subscription = open(&request(&origin, None));
    assert!(matches!(
        delivery(subscription.receive().unwrap()).message,
        SubscribeReposMessage::com_atproto_sync_subscribeRepos_sync(_)
    ));
    assert!(matches!(
        delivery(subscription.receive().unwrap()).message,
        SubscribeReposMessage::com_atproto_sync_subscribeRepos_account(_)
    ));
    assert!(matches!(
        delivery(subscription.receive().unwrap()).message,
        SubscribeReposMessage::com_atproto_sync_subscribeRepos_identity(_)
    ));
    assert_eq!(subscription.last_received_cursor().unwrap().as_i64(), 3);
    drop(subscription);
    peer.join().unwrap();
}

#[test]
fn requested_cursor_rejects_first_delivery_below_requested_without_progress() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("ws://{}", listener.local_addr().unwrap());
    let peer = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        upgrade(&mut s);
        send(&mut s, 2, &identity(4));
        eof(&mut s);
    });
    let mut subscription = open(&request(&origin, Some(JsonValue::Num(5.into()))));
    let failure = failed(subscription.receive());
    assert_eq!(
        failure.condition,
        SubscriptionCondition::Sequence(SequenceCondition::NonIncreasing)
    );
    assert_eq!(failure.requested_cursor().unwrap().as_i64(), 5);
    assert_eq!(failure.observed_sequence(), Some(4));
    assert_eq!(subscription.last_received_cursor(), None);
    assert!(!failure.origins().is_empty());
    peer.join().unwrap();
}

#[test]
fn sdk_receive_deadline_retains_public_transport_kernel_cause() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("ws://{}", listener.local_addr().unwrap());
    let peer = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        upgrade(&mut stream);
        eof(&mut stream);
    });
    let request = request(&origin, None);
    let SubscriptionOpen::Open(mut subscription) = request
        .open(SubscriptionControl::new(
            WebSocketCancellation::default(),
            Some(Instant::now() + Duration::from_millis(350)),
        ))
        .unwrap()
    else {
        panic!()
    };
    let failure = failed(subscription.receive());
    assert_eq!(
        failure.phase,
        SubscriptionPhase::Transport(WebSocketPhase::Read)
    );
    assert_eq!(failure.condition, SubscriptionCondition::DeadlineExceeded);
    let Some(SubscriptionCause::Transport(transport)) = failure.cause() else {
        panic!()
    };
    let mut original = transport.io_cause().unwrap();
    while let Some(nested) = original
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<std::io::Error>())
    {
        original = nested;
    }
    assert!(
        original.raw_os_error().is_some(),
        "SDK received only a synthetic control failure: {original:?}"
    );
    assert_eq!(transport.raw_os_error(), original.raw_os_error());
    assert_eq!(subscription.last_received_cursor(), None);
    assert!(matches!(
        subscription.receive().unwrap(),
        SubscriptionReceive::End(SubscriptionEnd::Failed)
    ));
    assert!(!format!(
        "{failure:?} {failure} {:?}",
        std::error::Error::source(&failure)
    )
    .contains(&origin));
    peer.join().unwrap();
}
