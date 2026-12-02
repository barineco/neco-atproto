use neco_atproto_core::{Cid, Nsid, RecordKey};
use neco_atproto_repo::mutation::{ApplyWriteAction, MutationError, RepoWrite};
use neco_atproto_repo::record::RecordLocator;

fn sample_locator() -> RecordLocator {
    RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice123").unwrap(),
        Nsid::new("app.bsky.feed.post").unwrap(),
        RecordKey::new("3k7c4o5j7z2").unwrap(),
    )
}

#[test]
fn apply_write_update_maps_to_update_existing_operation() {
    let write = RepoWrite::from_apply_write(
        ApplyWriteAction::Update,
        sample_locator(),
        Some(Cid::new("bafyreibj4lsc3z3qk3yx5m6n6m6jv4n5xv7kpx5z2u6i7m3fcz4l6s6f4i").unwrap()),
        neco_atproto_repo::mutation::RecordCas::Any,
        None,
    )
    .unwrap();

    assert_eq!(write.kind(), "update");
}

#[test]
fn delete_reports_invalid_swap_when_current_record_differs() {
    let write = RepoWrite::delete(
        sample_locator(),
        neco_atproto_repo::mutation::RecordCas::Exact(
            Cid::new("bafyreibj4lsc3z3qk3yx5m6n6m6jv4n5xv7kpx5z2u6i7m3fcz4l6s6f4i").unwrap(),
        ),
        None,
    );

    let error = write
        .validate_preconditions(
            Some(&Cid::new("bafyreid6x4m5v5qtk2bnk2kpx5v2vceoxkq4w2m7ip6d7qkvw7x4f5x3iq").unwrap()),
            None,
        )
        .unwrap_err();

    assert_eq!(
        error,
        MutationError::InvalidSwap {
            expected: neco_atproto_repo::mutation::RecordCas::Exact(
                Cid::new("bafyreibj4lsc3z3qk3yx5m6n6m6jv4n5xv7kpx5z2u6i7m3fcz4l6s6f4i").unwrap()
            ),
            actual: Some(
                Cid::new("bafyreid6x4m5v5qtk2bnk2kpx5v2vceoxkq4w2m7ip6d7qkvw7x4f5x3iq").unwrap()
            ),
        }
    );
}
