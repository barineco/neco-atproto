use neco_atproto_core::{AtUri, Nsid, RecordKey};
use neco_atproto_repo::error::RecordLocatorError;
use neco_atproto_repo::record::RecordLocator;

#[test]
fn record_locator_round_trips_at_uri() {
    let locator = RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice123").unwrap(),
        Nsid::new("app.bsky.feed.post").unwrap(),
        RecordKey::new("3k7c4o5j7z2").unwrap(),
    );

    assert_eq!(
        locator.at_uri().as_str(),
        "at://did:plc:alice123/app.bsky.feed.post/3k7c4o5j7z2"
    );
}

#[test]
fn record_locator_parses_full_at_uri() {
    let uri = AtUri::new("at://did:plc:alice123/app.bsky.feed.post/3k7c4o5j7z2").unwrap();
    let locator = RecordLocator::from_at_uri(&uri).unwrap();

    assert_eq!(locator.repo().as_str(), "did:plc:alice123");
    assert_eq!(locator.collection().as_str(), "app.bsky.feed.post");
    assert_eq!(locator.record_key().as_str(), "3k7c4o5j7z2");
}

#[test]
fn record_locator_rejects_collectionless_at_uri() {
    let uri = AtUri::new("at://alice.test").unwrap();
    let error = RecordLocator::from_at_uri(&uri).unwrap_err();

    assert_eq!(error, RecordLocatorError::MissingCollection);
}

#[test]
fn repository_locator_requires_resolved_did_authority() {
    let uri = AtUri::new("at://alice.test/app.bsky.feed.post/a").unwrap();
    assert!(
        matches!(RecordLocator::from_at_uri(&uri), Err(RecordLocatorError::UnresolvedAuthority(cause)) if cause.input() == "alice.test")
    );
}
