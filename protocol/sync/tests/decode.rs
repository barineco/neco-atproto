mod common;

use common::{cid_link, encode_frame};
use neco_atproto_sync::decode::{split_frame, RawFrameKind, SyncEvent};
use neco_atproto_sync::error::SyncError;
use neco_atproto_sync::helper::SubscribeReposKind;
use neco_cbor::{encode, encode_dag, CborValue};

fn encode_header(op: i64, kind: Option<&str>) -> Vec<u8> {
    let mut entries = vec![(
        CborValue::Text("op".into()),
        if op >= 0 {
            CborValue::Unsigned(op as u64)
        } else {
            CborValue::Negative(op)
        },
    )];

    if let Some(kind) = kind {
        entries.push((
            CborValue::Text("t".into()),
            CborValue::Text(kind.to_string()),
        ));
    }

    encode(&CborValue::Map(entries)).unwrap()
}

#[test]
fn split_frame_separates_message_header_and_payload() {
    let mut bytes = encode_header(1, Some("#commit"));
    bytes.extend_from_slice(b"body-bytes");

    let frame = split_frame(&bytes).unwrap();

    assert_eq!(
        frame.kind(),
        &RawFrameKind::Message(SubscribeReposKind::Commit)
    );
    assert_eq!(frame.payload(), b"body-bytes");
}

#[test]
fn split_frame_recognizes_error_frames() {
    let mut bytes = encode_header(-1, None);
    bytes.extend_from_slice(b"error-body");

    let frame = split_frame(&bytes).unwrap();

    assert_eq!(frame.kind(), &RawFrameKind::Error);
    assert_eq!(frame.payload(), b"error-body");
}

#[test]
fn decode_commit_event_preserves_opaque_blocks() {
    let frame = split_frame(&encode_frame(
        "#commit",
        &CborValue::Map(vec![
            (CborValue::Text("seq".into()), CborValue::Unsigned(12)),
            (
                CborValue::Text("repo".into()),
                CborValue::Text("did:plc:alice123".into()),
            ),
            (
                CborValue::Text("commit".into()),
                cid_link(&[
                    0x01, 0x71, 0x12, 0x20, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
                    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
                    0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
                ]),
            ),
            (
                CborValue::Text("rev".into()),
                CborValue::Text("3k7c4o5j7z2ab".into()),
            ),
            (CborValue::Text("since".into()), CborValue::Null),
            (
                CborValue::Text("blocks".into()),
                CborValue::Bytes(vec![0x01, 0x02, 0x03, 0x04]),
            ),
            (
                CborValue::Text("ops".into()),
                CborValue::Array(vec![CborValue::Map(vec![
                    (
                        CborValue::Text("action".into()),
                        CborValue::Text("create".into()),
                    ),
                    (
                        CborValue::Text("path".into()),
                        CborValue::Text("app.bsky.feed.post/3k7c4o5j7z2".into()),
                    ),
                    (
                        CborValue::Text("cid".into()),
                        cid_link(&[
                            0x01, 0x71, 0x12, 0x20, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
                            0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41, 0x42, 0x43,
                            0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
                        ]),
                    ),
                ])]),
            ),
            (CborValue::Text("tooBig".into()), CborValue::Bool(true)),
            (CborValue::Text("rebase".into()), CborValue::Bool(true)),
            (
                CborValue::Text("time".into()),
                CborValue::Text("2024-01-02T03:04:05Z".into()),
            ),
        ]),
    ))
    .unwrap();

    let event = SyncEvent::decode(frame).unwrap();

    match event {
        SyncEvent::Commit(commit) => {
            assert_eq!(commit.seq().as_u64(), 12);
            assert_eq!(commit.repo().as_str(), "did:plc:alice123");
            assert_eq!(commit.blocks(), &[0x01, 0x02, 0x03, 0x04]);
            assert_eq!(commit.ops().len(), 1);
            assert_eq!(commit.ops()[0].action(), "create");
            assert_eq!(commit.ops()[0].path(), "app.bsky.feed.post/3k7c4o5j7z2");
            assert_eq!(commit.time(), Some("2024-01-02T03:04:05Z"));
            assert!(commit.too_big());
            assert!(commit.rebase());
        }
        other => panic!("expected commit event, got {other:?}"),
    }
}

#[test]
fn decode_info_frame_maps_outdated_cursor_to_protocol_failure() {
    let frame = split_frame(&encode_frame(
        "#info",
        &CborValue::Map(vec![
            (
                CborValue::Text("name".into()),
                CborValue::Text("OutdatedCursor".into()),
            ),
            (
                CborValue::Text("message".into()),
                CborValue::Text("cursor is too old".into()),
            ),
        ]),
    ))
    .unwrap();

    let error = SyncEvent::decode(frame).unwrap_err();

    assert_eq!(
        error,
        SyncError::Protocol {
            name: "OutdatedCursor".to_string(),
            message: Some("cursor is too old".to_string()),
        }
    );
}

#[test]
fn decode_sync_identity_and_account_events_preserve_required_fields() {
    let sync_frame = split_frame(&encode_frame(
        "#sync",
        &CborValue::Map(vec![
            (CborValue::Text("seq".into()), CborValue::Unsigned(40)),
            (
                CborValue::Text("did".into()),
                CborValue::Text("did:plc:alice123".into()),
            ),
            (
                CborValue::Text("blocks".into()),
                CborValue::Bytes(vec![0x05, 0x06, 0x07]),
            ),
            (
                CborValue::Text("rev".into()),
                CborValue::Text("3k7c4o5j7z2ab".into()),
            ),
            (
                CborValue::Text("time".into()),
                CborValue::Text("2024-01-02T03:04:05Z".into()),
            ),
        ]),
    ))
    .unwrap();
    let identity_frame = split_frame(&encode_frame(
        "#identity",
        &CborValue::Map(vec![
            (CborValue::Text("seq".into()), CborValue::Unsigned(41)),
            (
                CborValue::Text("did".into()),
                CborValue::Text("did:plc:alice123".into()),
            ),
            (
                CborValue::Text("time".into()),
                CborValue::Text("2024-01-02T03:04:05Z".into()),
            ),
            (
                CborValue::Text("handle".into()),
                CborValue::Text("alice.test".into()),
            ),
        ]),
    ))
    .unwrap();
    let account_frame = split_frame(&encode_frame(
        "#account",
        &CborValue::Map(vec![
            (CborValue::Text("seq".into()), CborValue::Unsigned(42)),
            (
                CborValue::Text("did".into()),
                CborValue::Text("did:plc:alice123".into()),
            ),
            (
                CborValue::Text("time".into()),
                CborValue::Text("2024-01-02T03:04:05Z".into()),
            ),
            (CborValue::Text("active".into()), CborValue::Bool(false)),
            (
                CborValue::Text("status".into()),
                CborValue::Text("throttled".into()),
            ),
        ]),
    ))
    .unwrap();

    let sync = SyncEvent::decode(sync_frame).unwrap();
    let identity = SyncEvent::decode(identity_frame).unwrap();
    let account = SyncEvent::decode(account_frame).unwrap();

    match sync {
        SyncEvent::Sync(sync) => {
            assert_eq!(sync.seq().as_u64(), 40);
            assert_eq!(sync.did().as_str(), "did:plc:alice123");
            assert_eq!(sync.blocks(), &[0x05, 0x06, 0x07]);
        }
        other => panic!("expected sync event, got {other:?}"),
    }

    match identity {
        SyncEvent::Identity(identity) => {
            assert_eq!(identity.seq().as_u64(), 41);
            assert_eq!(identity.did().as_str(), "did:plc:alice123");
            assert_eq!(identity.handle().unwrap().as_str(), "alice.test");
        }
        other => panic!("expected identity event, got {other:?}"),
    }

    match account {
        SyncEvent::Account(account) => {
            assert_eq!(account.seq().as_u64(), 42);
            assert!(!account.active());
            assert_eq!(account.status(), Some("throttled"));
        }
        other => panic!("expected account event, got {other:?}"),
    }
}

#[test]
fn error_frame_is_decoded_to_sync_error_protocol() {
    let error_body = CborValue::Map(vec![
        (
            CborValue::Text("error".into()),
            CborValue::Text("FutureCursor".into()),
        ),
        (
            CborValue::Text("message".into()),
            CborValue::Text("cursor is in the future".into()),
        ),
    ]);
    let mut frame_bytes = encode_header(-1, None);
    frame_bytes.extend_from_slice(&encode_dag(&error_body).unwrap());

    let raw = split_frame(&frame_bytes).unwrap();
    let result = SyncEvent::decode(raw);

    match result {
        Err(SyncError::Protocol { name, message }) => {
            assert_eq!(name, "FutureCursor");
            assert_eq!(message, Some("cursor is in the future".to_string()));
        }
        other => panic!("expected Protocol error, got {other:?}"),
    }
}

#[test]
fn commit_event_roundtrip_through_encode_and_decode() {
    let body = CborValue::Map(vec![
        (CborValue::Text("seq".into()), CborValue::Unsigned(99)),
        (
            CborValue::Text("repo".into()),
            CborValue::Text("did:plc:roundtrip".into()),
        ),
        (
            CborValue::Text("commit".into()),
            cid_link(&[
                0x01, 0x71, 0x12, 0x20, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
                0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
                0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
            ]),
        ),
        (
            CborValue::Text("rev".into()),
            CborValue::Text("3k7c4o5j7z2ab".into()),
        ),
        (
            CborValue::Text("blocks".into()),
            CborValue::Bytes(vec![0xca, 0xfe]),
        ),
        (
            CborValue::Text("ops".into()),
            CborValue::Array(vec![CborValue::Map(vec![
                (
                    CborValue::Text("action".into()),
                    CborValue::Text("create".into()),
                ),
                (
                    CborValue::Text("path".into()),
                    CborValue::Text("app.bsky.feed.post/abc".into()),
                ),
                (
                    CborValue::Text("cid".into()),
                    cid_link(&[
                        0x01, 0x71, 0x12, 0x20, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
                        0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41, 0x42, 0x43,
                        0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f,
                    ]),
                ),
            ])]),
        ),
        (
            CborValue::Text("time".into()),
            CborValue::Text("2024-01-15T12:00:00.000Z".into()),
        ),
    ]);

    let frame_bytes = encode_frame("#commit", &body);
    let raw = split_frame(&frame_bytes).unwrap();
    let event = SyncEvent::decode(raw).unwrap();

    match event {
        SyncEvent::Commit(commit) => {
            assert_eq!(commit.seq().as_u64(), 99);
            assert_eq!(commit.repo().as_str(), "did:plc:roundtrip");
            assert_eq!(commit.rev().as_str(), "3k7c4o5j7z2ab");
            assert_eq!(commit.blocks(), &[0xca, 0xfe]);
            assert_eq!(commit.ops().len(), 1);
            assert_eq!(commit.ops()[0].action(), "create");
        }
        other => panic!("expected commit event, got {other:?}"),
    }
}

#[test]
fn identity_event_roundtrip_through_encode_and_decode() {
    let body = CborValue::Map(vec![
        (CborValue::Text("seq".into()), CborValue::Unsigned(200)),
        (
            CborValue::Text("did".into()),
            CborValue::Text("did:plc:roundtrip2".into()),
        ),
        (
            CborValue::Text("time".into()),
            CborValue::Text("2024-06-01T00:00:00.000Z".into()),
        ),
        (
            CborValue::Text("handle".into()),
            CborValue::Text("roundtrip.test".into()),
        ),
    ]);

    let frame_bytes = encode_frame("#identity", &body);
    let raw = split_frame(&frame_bytes).unwrap();
    let event = SyncEvent::decode(raw).unwrap();

    match event {
        SyncEvent::Identity(identity) => {
            assert_eq!(identity.seq().as_u64(), 200);
            assert_eq!(identity.did().as_str(), "did:plc:roundtrip2");
            assert_eq!(identity.handle().unwrap().as_str(), "roundtrip.test");
        }
        other => panic!("expected identity event, got {other:?}"),
    }
}
