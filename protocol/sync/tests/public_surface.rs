use neco_atproto_sync::decode::RawFrame;
use neco_atproto_sync::error::SyncError;
use neco_atproto_sync::helper::{SubscribeReposCursor, SubscribeReposEnvelope, SubscribeReposKind};
use neco_atproto_sync::split_frame;

#[test]
fn public_surface_exposes_minimal_sync_helper() {
    let cursor = SubscribeReposCursor::new(42);
    let envelope = SubscribeReposEnvelope::new(SubscribeReposKind::Commit, Some(cursor));

    assert_eq!(cursor.as_u64(), 42);
    assert_eq!(
        SubscribeReposCursor::LEXICON_ID,
        "com.atproto.sync.subscribeRepos"
    );
    assert_eq!(envelope.kind(), SubscribeReposKind::Commit);
    assert_eq!(envelope.seq(), Some(cursor));
    assert_eq!(
        SubscribeReposEnvelope::LEXICON_ID,
        "com.atproto.sync.subscribeRepos"
    );

    let _ = split_frame as fn(&[u8]) -> Result<RawFrame, SyncError>;
}
