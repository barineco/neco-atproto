use neco_atproto_sync::helper::SubscribeReposCursor;
use neco_atproto_sync::stream::{ReconnectDecision, ReconnectPolicy};

#[test]
fn reconnect_policy_requests_backfill_when_gap_is_small() {
    let policy = ReconnectPolicy::new(10);

    let decision = policy.on_sequence_gap(
        Some(SubscribeReposCursor::new(20)),
        SubscribeReposCursor::new(25),
    );

    assert_eq!(
        decision,
        ReconnectDecision::BackfillFrom(SubscribeReposCursor::new(21))
    );
}

#[test]
fn reconnect_policy_requests_fresh_stream_when_gap_is_large() {
    let policy = ReconnectPolicy::new(2);

    let decision = policy.on_sequence_gap(
        Some(SubscribeReposCursor::new(20)),
        SubscribeReposCursor::new(25),
    );

    assert_eq!(
        decision,
        ReconnectDecision::ReconnectFrom(Some(SubscribeReposCursor::new(20)))
    );
}
