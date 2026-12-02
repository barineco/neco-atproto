use neco_atproto_datum::{
    DatumError, IndexQuery, IndexStore, MstIndexStore, RecordStore, SharedIndexStore,
    SnapshotCondition,
};
use std::sync::{Arc, Mutex};

#[test]
fn candidate_exchange_rejects_other_repo_and_same_repo_unowned_writes() {
    for repo in ["did:plc:bob", "did:plc:alice"] {
        let mut current = SharedIndexStore(Arc::new(Mutex::new(MstIndexStore::new())));
        let mut candidate = current.candidate().unwrap();
        candidate
            .put_record("did:plc:alice", "app.test.record", "candidate", b"staged")
            .unwrap();
        let mut other = SharedIndexStore(current.0.clone());
        other
            .put_record(repo, "storage/session", "key\0", b"concurrent")
            .unwrap();
        assert!(matches!(
            current.replace_candidate(candidate, "did:plc:alice", None),
            Err(DatumError::Snapshot(
                SnapshotCondition::ConcurrentMutation { .. }
            ))
        ));
        assert_eq!(
            current
                .get_record(repo, "storage/session", "key\0")
                .unwrap(),
            Some(b"concurrent".to_vec())
        );
        assert_eq!(
            current
                .get_record("did:plc:alice", "app.test.record", "candidate")
                .unwrap(),
            None
        );
    }
}

#[test]
fn every_mutator_invalidates_a_whole_store_candidate() {
    let mutations: [fn(&mut SharedIndexStore); 9] = [
        |store| {
            store
                .put_record("did:plc:bob", "storage/session", "key\0", b"value")
                .unwrap()
        },
        |store| {
            store
                .delete_record("did:plc:bob", "storage/session", "key\0")
                .unwrap()
        },
        |store| {
            store
                .insert("did:plc:bob", "index", b"key", "record")
                .unwrap()
        },
        |store| store.delete("did:plc:bob", "index", "record").unwrap(),
        |store| store.clear("did:plc:bob", "index").unwrap(),
        |store| {
            store
                .hash_insert("did:plc:bob", "hash", b"tag", "record")
                .unwrap()
        },
        |store| {
            store
                .hash_delete("did:plc:bob", "hash", b"tag", "record")
                .unwrap()
        },
        |store| store.clear_repository_projection("did:plc:bob").unwrap(),
        |store| {
            store
                .delete_record_source("did:plc:bob", "app.test.record", "record")
                .unwrap()
        },
    ];
    for mutation in mutations {
        let mut current = SharedIndexStore(Arc::new(Mutex::new(MstIndexStore::new())));
        current
            .put_record("did:plc:bob", "storage/session", "key\0", b"value")
            .unwrap();
        current
            .insert("did:plc:bob", "index", b"key", "record")
            .unwrap();
        current
            .hash_insert("did:plc:bob", "hash", b"tag", "record")
            .unwrap();
        let candidate = current.candidate().unwrap();
        let mut other = SharedIndexStore(current.0.clone());
        mutation(&mut other);
        assert!(matches!(
            current.replace_candidate(candidate, "did:plc:alice", None),
            Err(DatumError::Snapshot(
                SnapshotCondition::ConcurrentMutation { .. }
            ))
        ));
    }
}

#[test]
fn successful_candidate_exchange_also_invalidates_earlier_candidates() {
    let mut current = SharedIndexStore(Arc::new(Mutex::new(MstIndexStore::new())));
    let stale = current.candidate().unwrap();
    let mut winning = current.candidate().unwrap();
    winning
        .put_record("did:plc:bob", "storage/session", "key\0", b"winner")
        .unwrap();
    current
        .replace_candidate(winning, "did:plc:bob", None)
        .unwrap();
    assert!(matches!(
        current.replace_candidate(stale, "did:plc:alice", None),
        Err(DatumError::Snapshot(
            SnapshotCondition::ConcurrentMutation { .. }
        ))
    ));
    assert_eq!(
        current
            .get_record("did:plc:bob", "storage/session", "key\0")
            .unwrap(),
        Some(b"winner".to_vec())
    );
}

#[test]
fn read_only_operations_leave_a_candidate_exchange_eligible() {
    let mut current = SharedIndexStore(Arc::new(Mutex::new(MstIndexStore::new())));
    let candidate = current.candidate().unwrap();
    let other = SharedIndexStore(current.0.clone());
    assert!(other
        .get_record("did:plc:bob", "storage/session", "key\0")
        .unwrap()
        .is_none());
    other.hash_get("did:plc:bob", "hash", b"tag").unwrap();
    other
        .query(&IndexQuery {
            repo: "did:plc:bob".into(),
            index_name: "index".into(),
            prefix: None,
            cursor: None,
            limit: 1,
            reverse: false,
        })
        .unwrap();
    current
        .replace_candidate(candidate, "did:plc:alice", None)
        .unwrap();
}

fn assert_distinct_state_conflict(failure: DatumError) {
    match failure {
        DatumError::Snapshot(SnapshotCondition::ConcurrentMutation { expected, actual }) => {
            assert!(expected.is_some());
            assert_ne!(expected, Some(actual));
        }
        other => panic!("state provenance conflict required: {other:?}"),
    }
}

#[test]
fn divergent_clones_with_the_same_write_count_have_distinct_state_identity() {
    let mut initial = MstIndexStore::new();
    initial
        .put_record("did:plc:bob", "storage/session", "key\0", b"initial")
        .unwrap();
    let mut fork_a = initial.clone();
    let mut fork_b = initial.clone();
    fork_a
        .put_record("did:plc:bob", "storage/session", "key\0", b"fork-a")
        .unwrap();
    fork_b
        .put_record("did:plc:bob", "storage/session", "key\0", b"fork-b")
        .unwrap();
    let candidate = fork_a.candidate().unwrap();
    assert_distinct_state_conflict(
        fork_b
            .replace_candidate(candidate, "did:plc:alice", None)
            .unwrap_err(),
    );
    assert_eq!(
        fork_b
            .get_record("did:plc:bob", "storage/session", "key\0")
            .unwrap(),
        Some(b"fork-b".to_vec())
    );
}

#[test]
fn separate_new_stores_with_identical_rows_and_write_counts_do_not_share_identity() {
    let mut first = MstIndexStore::new();
    let mut second = MstIndexStore::new();
    for store in [&mut first, &mut second] {
        store
            .put_record("did:plc:bob", "storage/session", "key\0", b"identical")
            .unwrap();
    }
    let candidate = first.candidate().unwrap();
    assert_distinct_state_conflict(
        second
            .replace_candidate(candidate, "did:plc:alice", None)
            .unwrap_err(),
    );
    assert_eq!(
        second
            .get_record("did:plc:bob", "storage/session", "key\0")
            .unwrap(),
        Some(b"identical".to_vec())
    );
}

#[test]
fn fresh_empty_stores_have_distinct_state_identity_before_any_mutation() {
    let first = MstIndexStore::new();
    let mut second = MstIndexStore::new();
    let candidate = first.candidate().unwrap();
    assert_distinct_state_conflict(
        second
            .replace_candidate(candidate, "did:plc:alice", None)
            .unwrap_err(),
    );
}

#[test]
fn direct_mutex_store_replacement_invalidates_the_old_candidate() {
    let mut current = SharedIndexStore(Arc::new(Mutex::new(MstIndexStore::new())));
    current
        .put_record("did:plc:bob", "storage/session", "key\0", b"before")
        .unwrap();
    let candidate = current.candidate().unwrap();
    let mut replacement = MstIndexStore::new();
    replacement
        .put_record(
            "did:plc:bob",
            "storage/session",
            "key\0",
            b"new-owner-write",
        )
        .unwrap();
    *current.0.lock().unwrap() = replacement;
    assert_distinct_state_conflict(
        current
            .replace_candidate(candidate, "did:plc:alice", None)
            .unwrap_err(),
    );
    assert_eq!(
        current
            .get_record("did:plc:bob", "storage/session", "key\0")
            .unwrap(),
        Some(b"new-owner-write".to_vec())
    );
}

#[test]
fn direct_mutex_mutation_invalidates_the_old_candidate() {
    let mut current = SharedIndexStore(Arc::new(Mutex::new(MstIndexStore::new())));
    let candidate = current.candidate().unwrap();
    current
        .0
        .lock()
        .unwrap()
        .put_record("did:plc:alice", "storage/session", "key\0", b"direct")
        .unwrap();
    assert_distinct_state_conflict(
        current
            .replace_candidate(candidate, "did:plc:alice", None)
            .unwrap_err(),
    );
    assert_eq!(
        current
            .get_record("did:plc:alice", "storage/session", "key\0")
            .unwrap(),
        Some(b"direct".to_vec())
    );
}

#[test]
fn unchanged_clones_share_the_exact_snapshot_identity() {
    let mut source = MstIndexStore::new();
    source
        .put_record("did:plc:bob", "storage/session", "key\0", b"unchanged")
        .unwrap();
    let mut unchanged = source.clone();
    let candidate = source.candidate().unwrap();
    unchanged
        .replace_candidate(candidate, "did:plc:alice", None)
        .unwrap();
    assert_eq!(
        unchanged
            .get_record("did:plc:bob", "storage/session", "key\0")
            .unwrap(),
        Some(b"unchanged".to_vec())
    );
}

#[test]
fn successful_exchange_refreshes_identity_even_when_the_candidate_is_unchanged() {
    let mut current = MstIndexStore::new();
    let candidate = current.candidate().unwrap();
    let reused = candidate.clone();
    current
        .replace_candidate(candidate, "did:plc:alice", None)
        .unwrap();
    assert_distinct_state_conflict(
        current
            .replace_candidate(reused, "did:plc:alice", None)
            .unwrap_err(),
    );
}

#[test]
fn mutation_followed_by_content_restoration_cannot_revalidate_an_old_token() {
    let mut current = MstIndexStore::new();
    current
        .put_record("did:plc:alice", "storage/session", "key\0", b"original")
        .unwrap();
    let candidate = current.candidate().unwrap();
    current
        .put_record("did:plc:alice", "storage/session", "key\0", b"temporary")
        .unwrap();
    current
        .put_record("did:plc:alice", "storage/session", "key\0", b"original")
        .unwrap();
    assert_distinct_state_conflict(
        current
            .replace_candidate(candidate, "did:plc:alice", None)
            .unwrap_err(),
    );
    assert_eq!(
        current
            .get_record("did:plc:alice", "storage/session", "key\0")
            .unwrap(),
        Some(b"original".to_vec())
    );
}
