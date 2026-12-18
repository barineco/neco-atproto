//! 内部のコミットイベントを subscribeRepos のワイヤー表現へ変換する。

use neco_atproto_core::Did;
use neco_atproto_repo::commit_manager::{CommitEvent as RepoCommitEvent, RepoOp};

use crate::decode::{CommitEvent, RepoOpMetadata};
use crate::helper::SubscribeReposCursor;

pub fn repo_event_to_wire(
    repo_did: &Did,
    seq: u64,
    event: &RepoCommitEvent,
    blocks: Vec<u8>,
    sequenced_at: &str,
) -> CommitEvent {
    let ops = event.ops.iter().map(repo_op_to_wire).collect::<Vec<_>>();

    CommitEvent::new(
        SubscribeReposCursor::new(seq),
        repo_did.clone(),
        event.commit_cid.clone(),
        event.commit.rev().clone(),
        None,
        blocks,
        ops,
        Some(sequenced_at.to_owned()),
        false,
        false,
    )
}

pub fn repo_sync_to_wire(
    repo_did: &Did,
    seq: u64,
    event: &RepoCommitEvent,
    blocks: Vec<u8>,
    sequenced_at: &str,
) -> Result<crate::decode::SyncSnapshotEvent, neco_atproto_core::DatetimeError> {
    Ok(crate::decode::SyncSnapshotEvent::new(
        SubscribeReposCursor::new(seq),
        repo_did.clone(),
        blocks,
        event.commit.rev().as_str().to_owned(),
        neco_atproto_core::Datetime::new(sequenced_at)?,
    ))
}

pub fn sequence_time() -> Result<String, std::time::SystemTimeError> {
    sequence_time_at(std::time::SystemTime::now())
}

fn sequence_time_at(time: std::time::SystemTime) -> Result<String, std::time::SystemTimeError> {
    let elapsed = time.duration_since(std::time::UNIX_EPOCH)?;
    let seconds = elapsed.as_secs();
    let days = (seconds / 86_400) as i64 + 719_468;
    let era = days / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_part = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_part + 2) / 5 + 1;
    let month = month_part + if month_part < 10 { 3 } else { -9 };
    let year = year + i64::from(month <= 2);
    let day_seconds = seconds % 86_400;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:06}Z",
        day_seconds / 3_600,
        day_seconds % 3_600 / 60,
        day_seconds % 60,
        elapsed.subsec_micros()
    ))
}

fn repo_op_to_wire(op: &RepoOp) -> RepoOpMetadata {
    match op {
        RepoOp::Create { path, cid } => {
            RepoOpMetadata::new("create", path.clone(), Some(cid.clone()), None)
        }
        RepoOp::Update {
            path,
            prev_cid,
            cid,
        } => RepoOpMetadata::new(
            "update",
            path.clone(),
            Some(cid.clone()),
            Some(prev_cid.clone()),
        ),
        RepoOp::Delete { path, prev_cid } => {
            RepoOpMetadata::new("delete", path.clone(), None, Some(prev_cid.clone()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_core::{Cid, Did};
    use neco_atproto_identity::EcdsaSignature;
    use neco_atproto_repo::commit_data::{CommitData, UnsignedCommitData};

    fn sample_did() -> Did {
        Did::new("did:plc:abc123def456ghi789jkl012").unwrap()
    }

    fn sample_cid_a() -> Cid {
        Cid::new("bafyreib2rxk3rybk3aobmv5cjuql3bm2twh4jo5uttv5tldsdmqpfwhxva").unwrap()
    }

    fn sample_cid_b() -> Cid {
        Cid::new("bafyreigjmx5n4r3ufbkqgtqxcppkxlpyhpu5z3rgkmw7lqmyfp42uxvtfu").unwrap()
    }

    fn sample_commit_data() -> CommitData {
        UnsignedCommitData::new(
            "did:plc:abc123def456ghi789jkl012".to_owned(),
            "3kfxw7r2k4j2x".to_owned(),
            sample_cid_a(),
            None,
        )
        .unwrap()
        .with_sig(EcdsaSignature::from_array([0; 64]))
    }

    #[test]
    fn sequence_clock_formats_utc_rfc3339_and_preserves_clock_failure() {
        use std::time::{Duration, UNIX_EPOCH};

        for (micros, expected) in [
            (0, "1970-01-01T00:00:00.000000Z"),
            (951_782_400_000_001, "2000-02-29T00:00:00.000001Z"),
            (1_704_067_199_999_999, "2023-12-31T23:59:59.999999Z"),
            (4_107_542_400_123_456, "2100-03-01T00:00:00.123456Z"),
        ] {
            let time = sequence_time_at(UNIX_EPOCH + Duration::from_micros(micros)).unwrap();
            assert_eq!(time, expected);
            neco_atproto_core::Datetime::new(time).expect("valid RFC 3339");
        }
        let failure = sequence_time_at(UNIX_EPOCH - Duration::from_micros(1)).unwrap_err();
        assert_eq!(failure.duration(), Duration::from_micros(1));
    }

    #[test]
    fn produced_messages_have_all_lexicon_required_fields() {
        use crate::encode::{encode_account_event, encode_commit_event, encode_identity_event};
        use neco_cbor::CborValue;

        let assert_required = |kind: &str, value: &CborValue| {
            let fields: &[&str] = match kind {
                "commit" => &[
                    "seq", "rebase", "tooBig", "repo", "commit", "rev", "since", "blocks", "ops",
                    "blobs", "time",
                ],
                "sync" => &["seq", "did", "blocks", "rev", "time"],
                "identity" => &["seq", "did", "time"],
                "account" => &["seq", "did", "time", "active"],
                "repoOp" => &["action", "path", "cid"],
                _ => panic!("unknown subscribeRepos event kind: {kind}"),
            };
            for field in fields {
                assert!(value.get(field).is_some(), "{kind}.{field} is required");
            }
        };
        for micros in [
            0,
            951_782_400_000_001,
            1_704_067_199_999_999,
            4_107_542_400_123_456,
        ] {
            let expected = "2026-10-15T10:00:00.123456Z";
            let rev = neco_atproto_core::Tid::next(None, micros, 1023).unwrap();
            let event = RepoCommitEvent {
                commit_cid: sample_cid_a(),
                prev: None,
                commit: UnsignedCommitData::new(
                    sample_did().as_str().to_owned(),
                    rev.as_str().to_owned(),
                    sample_cid_a(),
                    None,
                )
                .unwrap()
                .with_sig(EcdsaSignature::from_array([0; 64])),
                ops: vec![
                    RepoOp::Create {
                        path: "app.bsky.feed.post/aaa".to_owned(),
                        cid: sample_cid_b(),
                    },
                    RepoOp::Update {
                        path: "app.bsky.feed.post/bbb".to_owned(),
                        prev_cid: sample_cid_a(),
                        cid: sample_cid_b(),
                    },
                    RepoOp::Delete {
                        path: "app.bsky.feed.post/ccc".to_owned(),
                        prev_cid: sample_cid_b(),
                    },
                ],
            };
            let wire = repo_event_to_wire(&sample_did(), 42, &event, vec![], expected);
            assert_eq!(wire.time(), Some(expected));
            let payload = encode_commit_event(&wire).unwrap();
            let commit = neco_cbor::decode_dag(&payload).unwrap();
            assert_required("commit", &commit);
            assert_eq!(commit.get("blobs"), Some(&CborValue::Array(vec![])));
            assert_eq!(commit.get("since"), Some(&CborValue::Null));
            assert_eq!(commit.required_text("time").unwrap(), expected);
            let sync =
                repo_sync_to_wire(&sample_did(), 45, &event, vec![1, 2, 3], expected).unwrap();
            let payload = crate::encode::encode_sync_event(&sync).unwrap();
            assert_required("sync", &neco_cbor::decode_dag(&payload).unwrap());
            let decoded = crate::decode::SyncEvent::decode(crate::decode::RawFrame::new(
                crate::decode::RawFrameKind::Message(crate::helper::SubscribeReposKind::Sync),
                payload,
            ))
            .unwrap();
            assert_eq!(decoded, crate::decode::SyncEvent::Sync(sync));
            let CborValue::Array(ops) = commit.get("ops").unwrap() else {
                panic!("ops must be an array");
            };
            for op in ops {
                assert_required("repoOp", op);
            }
            assert!(ops[0].get("prev").is_none());
            assert!(matches!(ops[1].get("prev"), Some(CborValue::Tag(42, _))));
            assert_eq!(ops[2].get("cid"), Some(&CborValue::Null));
            for (kind, payload) in [
                (
                    "account",
                    encode_account_event(43, &sample_did(), expected, false, Some("deactivated"))
                        .unwrap(),
                ),
                (
                    "identity",
                    encode_identity_event(44, &sample_did(), expected, None).unwrap(),
                ),
            ] {
                assert_required(kind, &neco_cbor::decode_dag(&payload).unwrap());
            }
        }
    }

    #[test]
    fn create_op_maps_correctly() {
        let event = RepoCommitEvent {
            commit_cid: sample_cid_a(),
            prev: None,
            commit: sample_commit_data(),
            ops: vec![RepoOp::Create {
                path: "app.bsky.feed.post/aaa".to_owned(),
                cid: sample_cid_b(),
            }],
        };
        let wire = repo_event_to_wire(&sample_did(), 1, &event, vec![], "2026-10-15T10:00:00Z");
        assert_eq!(wire.ops().len(), 1);
        assert_eq!(wire.ops()[0].action(), "create");
        assert_eq!(wire.ops()[0].path(), "app.bsky.feed.post/aaa");
        assert_eq!(wire.ops()[0].cid(), Some(&sample_cid_b()));
        assert_eq!(wire.ops()[0].prev(), None);
        assert_eq!(wire.seq().as_u64(), 1);
    }

    #[test]
    fn update_op_maps_with_prev_cid() {
        let event = RepoCommitEvent {
            commit_cid: sample_cid_a(),
            prev: Some(sample_cid_b()),
            commit: sample_commit_data(),
            ops: vec![RepoOp::Update {
                path: "app.bsky.feed.post/bbb".to_owned(),
                prev_cid: sample_cid_a(),
                cid: sample_cid_b(),
            }],
        };
        let wire = repo_event_to_wire(&sample_did(), 2, &event, vec![], "2026-10-15T10:00:00Z");
        let op = &wire.ops()[0];
        assert_eq!(op.action(), "update");
        assert_eq!(op.path(), "app.bsky.feed.post/bbb");
        assert_eq!(op.cid(), Some(&sample_cid_b()));
        assert_eq!(op.prev(), Some(&sample_cid_a()));
    }

    #[test]
    fn delete_op_maps_with_no_cid_but_prev() {
        let event = RepoCommitEvent {
            commit_cid: sample_cid_a(),
            prev: Some(sample_cid_b()),
            commit: sample_commit_data(),
            ops: vec![RepoOp::Delete {
                path: "app.bsky.feed.post/ccc".to_owned(),
                prev_cid: sample_cid_b(),
            }],
        };
        let wire = repo_event_to_wire(&sample_did(), 3, &event, vec![], "2026-10-15T10:00:00Z");
        let op = &wire.ops()[0];
        assert_eq!(op.action(), "delete");
        assert_eq!(op.path(), "app.bsky.feed.post/ccc");
        assert_eq!(op.cid(), None);
        assert_eq!(op.prev(), Some(&sample_cid_b()));
    }

    #[test]
    fn since_is_always_none_with_current_signature() {
        let event = RepoCommitEvent {
            commit_cid: sample_cid_a(),
            prev: Some(sample_cid_b()),
            commit: sample_commit_data(),
            ops: vec![],
        };
        let wire = repo_event_to_wire(&sample_did(), 5, &event, vec![], "2026-10-15T10:00:00Z");
        assert_eq!(wire.since(), None);
        assert!(!wire.too_big());
        assert!(!wire.rebase());
    }
}
