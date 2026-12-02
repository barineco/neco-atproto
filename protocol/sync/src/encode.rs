//! `subscribeRepos` フレームをエンコードする。

use neco_atproto_core::{Cid, Did, Handle, Tid};
use neco_cbor::CborValue;

use crate::decode::{CommitEvent, RawFrame, RawFrameKind, RepoOpMetadata};
use crate::error::SyncError;
use crate::helper::SubscribeReposKind;

/// `RawFrame` をワイヤー bytes に変換する。CBOR でエンコードされた
/// header + payload を連結する、`decode::split_frame` の逆操作。
pub fn build_raw_frame(kind: RawFrameKind, payload: Vec<u8>) -> Result<Vec<u8>, SyncError> {
    let header = encode_frame_header(&kind)?;
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// `CommitEvent` を payload bytes (DAG-CBOR) に書き出す。
///
/// 戻り値は `build_raw_frame` の `payload` 引数として渡せる。
pub fn encode_commit_event(event: &CommitEvent) -> Result<Vec<u8>, SyncError> {
    let value = commit_event_to_cbor(event)?;
    encode_dag(&value)
}

pub fn encode_sync_event(event: &crate::decode::SyncSnapshotEvent) -> Result<Vec<u8>, SyncError> {
    encode_dag(&CborValue::Map(vec![
        (
            CborValue::Text("seq".to_owned()),
            CborValue::Unsigned(event.seq().as_u64()),
        ),
        (CborValue::Text("did".to_owned()), encode_did(event.did())),
        (
            CborValue::Text("blocks".to_owned()),
            CborValue::Bytes(event.blocks().to_vec()),
        ),
        (
            CborValue::Text("rev".to_owned()),
            CborValue::Text(event.rev().to_owned()),
        ),
        (
            CborValue::Text("time".to_owned()),
            CborValue::Text(event.time().as_str().to_owned()),
        ),
    ]))
}

pub fn encode_account_event(
    seq: u64,
    did: &Did,
    time: &str,
    active: bool,
    status: Option<&str>,
) -> Result<Vec<u8>, SyncError> {
    let mut entries = vec![
        (CborValue::Text("seq".to_owned()), CborValue::Unsigned(seq)),
        (CborValue::Text("did".to_owned()), encode_did(did)),
        (
            CborValue::Text("time".to_owned()),
            CborValue::Text(time.to_owned()),
        ),
        (
            CborValue::Text("active".to_owned()),
            CborValue::Bool(active),
        ),
    ];
    if let Some(status) = status {
        entries.push((
            CborValue::Text("status".to_owned()),
            CborValue::Text(status.to_owned()),
        ));
    }
    encode_dag(&CborValue::Map(entries))
}

pub fn encode_identity_event(
    seq: u64,
    did: &Did,
    time: &str,
    handle: Option<&Handle>,
) -> Result<Vec<u8>, SyncError> {
    let mut entries = vec![
        (CborValue::Text("seq".to_owned()), CborValue::Unsigned(seq)),
        (CborValue::Text("did".to_owned()), encode_did(did)),
        (
            CborValue::Text("time".to_owned()),
            CborValue::Text(time.to_owned()),
        ),
    ];
    if let Some(handle) = handle {
        entries.push((
            CborValue::Text("handle".to_owned()),
            CborValue::Text(handle.as_str().to_owned()),
        ));
    }
    encode_dag(&CborValue::Map(entries))
}

pub fn encode_info(name: &str, message: Option<&str>) -> Result<Vec<u8>, SyncError> {
    let mut entries = vec![(
        CborValue::Text("name".to_owned()),
        CborValue::Text(name.to_owned()),
    )];
    if let Some(message) = message {
        entries.push((
            CborValue::Text("message".to_owned()),
            CborValue::Text(message.to_owned()),
        ));
    }
    encode_dag(&CborValue::Map(entries))
}

fn encode_frame_header(kind: &RawFrameKind) -> Result<Vec<u8>, SyncError> {
    let value = match kind {
        RawFrameKind::Message(message_kind) => CborValue::Map(vec![
            (CborValue::Text("op".to_owned()), CborValue::Unsigned(1)),
            (
                CborValue::Text("t".to_owned()),
                CborValue::Text(message_kind_to_str(*message_kind).to_owned()),
            ),
        ]),
        RawFrameKind::Error => CborValue::Map(vec![(
            CborValue::Text("op".to_owned()),
            CborValue::Negative(-1),
        )]),
    };
    encode_dag(&value)
}

fn message_kind_to_str(kind: SubscribeReposKind) -> &'static str {
    match kind {
        SubscribeReposKind::Commit => "#commit",
        SubscribeReposKind::Sync => "#sync",
        SubscribeReposKind::Identity => "#identity",
        SubscribeReposKind::Account => "#account",
        SubscribeReposKind::Info => "#info",
    }
}

fn commit_event_to_cbor(event: &CommitEvent) -> Result<CborValue, SyncError> {
    let time = event
        .time()
        .ok_or(SyncError::Encode("missing commit time"))?;
    let mut entries: Vec<(CborValue, CborValue)> = Vec::with_capacity(11);

    entries.push((
        CborValue::Text("seq".to_owned()),
        CborValue::Unsigned(event.seq().as_u64()),
    ));
    entries.push((CborValue::Text("repo".to_owned()), encode_did(event.repo())));
    entries.push((
        CborValue::Text("commit".to_owned()),
        encode_cid(event.commit())?,
    ));
    entries.push((CborValue::Text("rev".to_owned()), encode_tid(event.rev())));
    if let Some(since) = event.since() {
        entries.push((CborValue::Text("since".to_owned()), encode_tid(since)));
    } else {
        entries.push((CborValue::Text("since".to_owned()), CborValue::Null));
    }
    entries.push((
        CborValue::Text("blocks".to_owned()),
        CborValue::Bytes(event.blocks().to_vec()),
    ));
    entries.push((CborValue::Text("ops".to_owned()), encode_ops(event.ops())?));
    entries.push((
        CborValue::Text("blobs".to_owned()),
        CborValue::Array(Vec::new()),
    ));
    entries.push((
        CborValue::Text("time".to_owned()),
        CborValue::Text(time.to_owned()),
    ));
    entries.push((
        CborValue::Text("tooBig".to_owned()),
        CborValue::Bool(event.too_big()),
    ));
    entries.push((
        CborValue::Text("rebase".to_owned()),
        CborValue::Bool(event.rebase()),
    ));

    Ok(CborValue::Map(entries))
}

fn encode_ops(ops: &[RepoOpMetadata]) -> Result<CborValue, SyncError> {
    let mut out = Vec::with_capacity(ops.len());
    for op in ops {
        let mut entries: Vec<(CborValue, CborValue)> = Vec::with_capacity(4);
        entries.push((
            CborValue::Text("action".to_owned()),
            CborValue::Text(op.action().to_owned()),
        ));
        entries.push((
            CborValue::Text("path".to_owned()),
            CborValue::Text(op.path().to_owned()),
        ));
        match op.cid() {
            Some(cid) => entries.push((CborValue::Text("cid".to_owned()), encode_cid(cid)?)),
            None => entries.push((CborValue::Text("cid".to_owned()), CborValue::Null)),
        }
        if let Some(prev) = op.prev() {
            entries.push((CborValue::Text("prev".to_owned()), encode_cid(prev)?));
        }
        out.push(CborValue::Map(entries));
    }
    Ok(CborValue::Array(out))
}

fn encode_did(did: &Did) -> CborValue {
    CborValue::Text(did.as_str().to_owned())
}

fn encode_tid(tid: &Tid) -> CborValue {
    CborValue::Text(tid.as_str().to_owned())
}

/// `Cid` を DAG-CBOR タグ 42 表現に変換する。先頭バイトは multibase
/// identity の慣例で、`decode_cid_value` がこの prefix を厳密に要求する。
fn encode_cid(cid: &Cid) -> Result<CborValue, SyncError> {
    let parsed = neco_cid::Cid::from_multibase(cid.as_str())
        .map_err(|_| SyncError::Encode("invalid cid multibase string"))?;
    let raw = parsed.to_bytes();
    let mut tagged = Vec::with_capacity(1 + raw.len());
    tagged.push(0x00);
    tagged.extend_from_slice(&raw);
    Ok(CborValue::Tag(42, Box::new(CborValue::Bytes(tagged))))
}

fn encode_dag(value: &CborValue) -> Result<Vec<u8>, SyncError> {
    neco_cbor::encode_dag(value).map_err(SyncError::CborEncode)
}

/// `CommitEvent` を 1 本のワイヤー bytes (header + payload) に組み立てる、
/// `build_raw_frame` + `encode_commit_event` の便利ラッパー。
pub fn build_commit_frame(event: &CommitEvent) -> Result<Vec<u8>, SyncError> {
    let payload = encode_commit_event(event)?;
    build_raw_frame(RawFrameKind::Message(SubscribeReposKind::Commit), payload)
}

/// `RawFrame` を直接組み立てる便利関数 (test 等で使う)。
pub fn build_raw_frame_value(kind: RawFrameKind, payload: Vec<u8>) -> RawFrame {
    RawFrame::new(kind, payload)
}

/// ErrorFrame を 1 本のワイヤー bytes にエンコードする、
/// `decode::decode_error_frame` の逆操作。`name` は subscribeRepos の
/// error 名 (`FutureCursor` 等)、`message` は人間向け補足。
pub fn build_error_frame(name: &str, message: Option<&str>) -> Result<Vec<u8>, SyncError> {
    let mut entries: Vec<(CborValue, CborValue)> = Vec::with_capacity(2);
    entries.push((
        CborValue::Text("error".to_owned()),
        CborValue::Text(name.to_owned()),
    ));
    if let Some(m) = message {
        entries.push((
            CborValue::Text("message".to_owned()),
            CborValue::Text(m.to_owned()),
        ));
    }
    let payload = encode_dag(&CborValue::Map(entries))?;
    build_raw_frame(RawFrameKind::Error, payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::{split_frame, SyncEvent};
    use crate::helper::SubscribeReposCursor;
    use neco_atproto_core::{Cid, Did, Tid};

    fn sample_cid() -> Cid {
        Cid::new("bafyreib2rxk3rybk3aobmv5cjuql3bm2twh4jo5uttv5tldsdmqpfwhxva").unwrap()
    }

    fn sample_did() -> Did {
        Did::new("did:plc:abc123def456ghi789jkl012").unwrap()
    }

    fn sample_tid() -> Tid {
        Tid::new("3kfxw7r2k4j2x").unwrap()
    }

    fn sample_event() -> CommitEvent {
        CommitEvent::new(
            SubscribeReposCursor::new(42),
            sample_did(),
            sample_cid(),
            sample_tid(),
            None,
            vec![0xDE, 0xAD, 0xBE, 0xEF],
            vec![RepoOpMetadata::new(
                "create",
                "app.bsky.feed.post/abc123",
                Some(sample_cid()),
                None,
            )],
            Some("2024-01-01T00:00:00Z".to_owned()),
            false,
            false,
        )
    }

    #[test]
    fn commit_event_roundtrip_minimal() {
        let original = sample_event();
        let bytes = build_commit_frame(&original).expect("encode");
        let frame = split_frame(&bytes).expect("split");
        let decoded = match SyncEvent::decode(frame).expect("decode") {
            SyncEvent::Commit(c) => c,
            other => panic!("expected Commit, got {other:?}"),
        };
        assert_eq!(original, decoded);
    }

    #[test]
    fn commit_event_roundtrip_with_since_and_multiple_ops() {
        let event = CommitEvent::new(
            SubscribeReposCursor::new(99),
            sample_did(),
            sample_cid(),
            sample_tid(),
            Some(Tid::new("3kfxw7r2k4j2y").unwrap()),
            vec![0x01, 0x02, 0x03],
            vec![
                RepoOpMetadata::new("create", "app.bsky.feed.post/aaa", Some(sample_cid()), None),
                RepoOpMetadata::new(
                    "update",
                    "app.bsky.feed.post/bbb",
                    Some(sample_cid()),
                    Some(sample_cid()),
                ),
                RepoOpMetadata::new("delete", "app.bsky.feed.post/ccc", None, None),
            ],
            Some("2024-06-15T12:34:56Z".to_owned()),
            false,
            false,
        );
        let bytes = build_commit_frame(&event).expect("encode");
        let frame = split_frame(&bytes).expect("split");
        let decoded = match SyncEvent::decode(frame).expect("decode") {
            SyncEvent::Commit(c) => c,
            other => panic!("expected Commit, got {other:?}"),
        };
        assert_eq!(event, decoded);
    }

    #[test]
    fn commit_event_roundtrip_too_big_flag() {
        let event = CommitEvent::new(
            SubscribeReposCursor::new(7),
            sample_did(),
            sample_cid(),
            sample_tid(),
            None,
            vec![],
            vec![],
            Some("2024-01-01T00:00:00Z".to_owned()),
            true,
            false,
        );
        let bytes = build_commit_frame(&event).expect("encode");
        let frame = split_frame(&bytes).expect("split");
        let decoded = match SyncEvent::decode(frame).expect("decode") {
            SyncEvent::Commit(c) => c,
            other => panic!("expected Commit, got {other:?}"),
        };
        assert_eq!(event, decoded);
        assert!(decoded.too_big());
    }

    #[test]
    fn raw_frame_header_kind_is_preserved() {
        let payload = vec![0x42];
        let bytes = build_raw_frame(
            RawFrameKind::Message(SubscribeReposKind::Commit),
            payload.clone(),
        )
        .expect("build");
        let frame = split_frame(&bytes).expect("split");
        assert_eq!(
            frame.kind(),
            &RawFrameKind::Message(SubscribeReposKind::Commit)
        );
        assert_eq!(frame.payload(), payload.as_slice());
    }

    /// ErrorFrame の encode/decode 対称性。`build_error_frame` の出力を
    /// decode に通すと `SyncError::Protocol { name, message }` に復元される。
    #[test]
    fn error_frame_with_message_roundtrip() {
        let bytes =
            build_error_frame("ConsumerTooSlow", Some("subscriber lagged")).expect("encode");
        let frame = split_frame(&bytes).expect("split");
        let result = SyncEvent::decode(frame);
        match result {
            Err(crate::error::SyncError::Protocol { name, message }) => {
                assert_eq!(name, "ConsumerTooSlow");
                assert_eq!(message.as_deref(), Some("subscriber lagged"));
            }
            other => panic!("expected Protocol error, got {other:?}"),
        }
    }

    #[test]
    fn error_frame_without_message_roundtrip() {
        let bytes = build_error_frame("FutureCursor", None).expect("encode");
        let frame = split_frame(&bytes).expect("split");
        let result = SyncEvent::decode(frame);
        match result {
            Err(crate::error::SyncError::Protocol { name, message }) => {
                assert_eq!(name, "FutureCursor");
                assert_eq!(message, None);
            }
            other => panic!("expected Protocol error, got {other:?}"),
        }
    }
}
