// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

mod account;
mod event;
mod failure;
mod invite;
pub(crate) mod migration;
pub(crate) mod oauth;
mod plan;
mod plc;
pub(crate) mod repository;
pub(crate) mod session;
mod view;

pub(crate) use account::{decide_account_creation, AccountCreationIntent, InviteSettlement};
pub(crate) use event::{EventDraft, EventDraftKind};
pub(crate) use failure::{
    Decision, InviteCode, InviteTarget, OAuthKeyTarget, Operation, Outcome, Refusal,
    TransactionFailure, TransactionTarget,
};
pub(crate) use invite::{
    decide_invite_creation, decide_invite_disable, InviteCreationIntent, InviteDisableIntent,
};
pub(crate) use migration::{
    decide_event_generation, decide_legacy_journal_completion, decide_migration_chunk,
    decide_migration_completion,
};
pub(crate) use plan::BatchPlan;
#[cfg(test)]
pub(crate) use plc::decide_put_pending_plc_genesis;
pub(crate) use plc::{
    decide_advance_pending_plc_genesis, decide_prepare_plc_genesis,
    decide_release_pending_plc_genesis, decide_release_rejected_plc_genesis,
    AdvancePendingPlcGenesisIntent,
};
pub use view::TransactionView;

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    #[cfg(feature = "test-fixtures")]
    use std::sync::Mutex;

    use super::*;
    use crate::persistent_state::{
        DurableEvent, PersistenceFailure, PersistentStateStore, SharedBlockStore,
    };
    use crate::storage_ports::{
        MemoryBlobStore, MemoryMetadataStore, MetadataBatchOp, MetadataTableStats, PdsMetadataRead,
        PdsMetadataWrite, StorageError, StorageErrorKind, StorageReadMetrics, TABLE_META,
    };
    use crate::store_adapter::PdsStoreAdapter;
    use crate::write_transaction::plan::BatchPlan;

    struct FaultMetadata {
        inner: MemoryMetadataStore,
        fail_read: AtomicBool,
        fail_commit: AtomicBool,
    }

    impl FaultMetadata {
        fn new() -> Self {
            Self {
                inner: MemoryMetadataStore::new(),
                fail_read: AtomicBool::new(false),
                fail_commit: AtomicBool::new(false),
            }
        }
    }

    impl PdsMetadataRead for FaultMetadata {
        fn schema_version(&self) -> Result<u32, StorageError> {
            self.inner.schema_version()
        }

        fn event_generation_identity(&self) -> Result<String, StorageError> {
            self.inner.event_generation_identity()
        }

        fn get_kv(&self, table: &'static str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
            if self.fail_read.load(Ordering::SeqCst) {
                return Err(StorageError::new(
                    "get kv",
                    key,
                    StorageErrorKind::Database,
                    "injected read failure",
                ));
            }
            self.inner.get_kv(table, key)
        }

        fn list_kv(&self, table: &'static str) -> Result<Vec<(String, Vec<u8>)>, StorageError> {
            self.inner.list_kv(table)
        }

        fn resolve_handle(&self, handle: &str) -> Result<Option<String>, StorageError> {
            self.inner.resolve_handle(handle)
        }

        fn list_session_hashes_for_did(&self, did: &str) -> Result<Vec<String>, StorageError> {
            self.inner.list_session_hashes_for_did(did)
        }

        fn lookup_event_seq_by_identity(
            &self,
            identity: &str,
        ) -> Result<Option<u64>, StorageError> {
            self.inner.lookup_event_seq_by_identity(identity)
        }

        fn read_metrics(&self) -> StorageReadMetrics {
            self.inner.read_metrics()
        }

        fn inspect_stats(&self) -> Result<MetadataTableStats, StorageError> {
            self.inner.inspect_stats()
        }

        fn get_event_by_seq(&self, seq: u64) -> Result<Option<DurableEvent>, StorageError> {
            self.inner.get_event_by_seq(seq)
        }

        fn find_event(&self, identity: &str) -> Result<Option<DurableEvent>, StorageError> {
            self.inner.find_event(identity)
        }

        fn list_events_since(
            &self,
            after_seq: u64,
            limit: usize,
        ) -> Result<Vec<DurableEvent>, StorageError> {
            self.inner.list_events_since(after_seq, limit)
        }

        fn all_events(&self) -> Result<Vec<DurableEvent>, StorageError> {
            self.inner.all_events()
        }

        fn last_seq(&self) -> Result<u64, StorageError> {
            self.inner.last_seq()
        }

        fn event_read_count(&self) -> u64 {
            self.inner.event_read_count()
        }
    }

    impl PdsMetadataWrite for FaultMetadata {
        fn set_event_generation_identity(&self, identity: &str) -> Result<(), StorageError> {
            self.inner.set_event_generation_identity(identity)
        }

        fn put_kv(&self, table: &'static str, key: &str, value: &[u8]) -> Result<(), StorageError> {
            self.inner.put_kv(table, key, value)
        }

        fn delete_kv(&self, table: &'static str, key: &str) -> Result<(), StorageError> {
            self.inner.delete_kv(table, key)
        }

        fn put_account_with_handle(
            &self,
            did: &str,
            handle: &str,
            account_bytes: &[u8],
        ) -> Result<(), StorageError> {
            self.inner
                .put_account_with_handle(did, handle, account_bytes)
        }

        fn delete_account_with_handle(&self, did: &str, handle: &str) -> Result<(), StorageError> {
            self.inner.delete_account_with_handle(did, handle)
        }

        fn put_session_for_did(
            &self,
            did: &str,
            token_hash: &str,
            session_bytes: &[u8],
        ) -> Result<(), StorageError> {
            self.inner
                .put_session_for_did(did, token_hash, session_bytes)
        }

        fn delete_session(&self, token_hash: &str) -> Result<(), StorageError> {
            self.inner.delete_session(token_hash)
        }

        fn delete_sessions_for_did(&self, did: &str) -> Result<usize, StorageError> {
            self.inner.delete_sessions_for_did(did)
        }

        fn put_event_identity_index(&self, identity: &str, seq: u64) -> Result<(), StorageError> {
            self.inner.put_event_identity_index(identity, seq)
        }

        fn apply_batch(&self, ops: &[MetadataBatchOp]) -> Result<(), StorageError> {
            if self.fail_commit.load(Ordering::SeqCst) {
                return Err(StorageError::new(
                    "apply batch",
                    "batch",
                    StorageErrorKind::Database,
                    "injected commit failure",
                ));
            }
            self.inner.apply_batch(ops)
        }
    }

    fn decide_meta_put(
        view: &TransactionView<'_>,
        key: &str,
        value: &[u8],
    ) -> Result<Decision<Option<Vec<u8>>, Refusal>, PersistenceFailure> {
        let previous = view.get_kv(TABLE_META, key)?;
        let writes = BatchPlan::new(vec![MetadataBatchOp::Put {
            table: TABLE_META,
            key: key.to_owned(),
            value: value.to_vec(),
        }]);
        Ok(Decision {
            writes,
            outcome: Outcome::Admit(previous),
        })
    }

    fn find_storage_error(err: &dyn Error) -> Option<&StorageError> {
        let mut current = err.source();
        while let Some(source) = current {
            if let Some(storage) = source.downcast_ref::<StorageError>() {
                return Some(storage);
            }
            current = source.source();
        }
        None
    }

    #[test]
    fn decision_on_in_memory_view_is_deterministic_without_guard() {
        let persistent = PersistentStateStore::in_memory().expect("in memory store");
        let view = TransactionView::new(
            persistent.metadata_read().as_ref(),
            persistent.block_reader(),
        );
        let first = decide_meta_put(&view, "k1", b"v1").expect("first decision");
        let second = decide_meta_put(&view, "k1", b"v1").expect("second decision");
        assert_eq!(first, second);
    }

    #[test]
    fn transact_and_read_roundtrip_on_adapter() {
        let adapter = PdsStoreAdapter::new().expect("adapter");
        let outcome = adapter
            .transact(
                Operation::Preferences,
                TransactionTarget::StoreMeta,
                |view| decide_meta_put(view, "custom_key", b"custom_val"),
            )
            .expect("transact");
        assert_eq!(outcome, Outcome::Admit(None));
        let stored = adapter
            .read(|view| view.get_kv(TABLE_META, "custom_key"))
            .expect("read")
            .expect("inner get_kv");
        assert_eq!(stored.as_deref(), Some(b"custom_val".as_slice()));
    }

    #[test]
    fn transaction_failure_preserves_persistence_and_storage_source_chain() {
        let meta = Arc::new(FaultMetadata::new());
        let adapter = PdsStoreAdapter::from_parts(
            Arc::clone(&meta) as Arc<dyn PdsMetadataWrite>,
            Arc::new(MemoryBlobStore::new()),
            SharedBlockStore::in_memory(),
        )
        .expect("from_parts");

        meta.fail_read.store(true, Ordering::SeqCst);
        let read_err = adapter
            .transact(
                Operation::Preferences,
                TransactionTarget::StoreMeta,
                |view| decide_meta_put(view, "k", b"v"),
            )
            .expect_err("read failure must propagate");
        assert!(matches!(read_err, TransactionFailure::Read { .. }));
        assert!(read_err
            .source()
            .and_then(|s| s.downcast_ref::<PersistenceFailure>())
            .is_some());
        let storage = find_storage_error(&read_err).expect("StorageError in source chain");
        assert!(storage.detail.contains("injected read failure"));
        meta.fail_read.store(false, Ordering::SeqCst);

        meta.fail_commit.store(true, Ordering::SeqCst);
        let commit_err = adapter
            .transact(
                Operation::Preferences,
                TransactionTarget::StoreMeta,
                |view| decide_meta_put(view, "k", b"v"),
            )
            .expect_err("commit failure must propagate");
        assert!(matches!(commit_err, TransactionFailure::Commit { .. }));
        assert!(commit_err
            .source()
            .and_then(|s| s.downcast_ref::<PersistenceFailure>())
            .is_some());
        let storage = find_storage_error(&commit_err).expect("StorageError in source chain");
        assert!(storage.detail.contains("injected commit failure"));

        let commit_events_err = adapter
            .transact(
                Operation::EventImport,
                TransactionTarget::StoreMeta,
                |_view| {
                    let writes = BatchPlan::new(vec![MetadataBatchOp::AppendEvent {
                        seq: 1,
                        identity: "evt-1".to_owned(),
                        bytes: b"{}".to_vec(),
                    }]);
                    Ok(Decision::<(), Refusal> {
                        writes,
                        outcome: Outcome::Admit(()),
                    })
                },
            )
            .expect_err("event commit failure must propagate");
        assert!(matches!(
            commit_events_err,
            TransactionFailure::CommitEvents {
                ref seq_range,
                ..
            } if *seq_range == (1..=1)
        ));
        assert!(commit_events_err
            .source()
            .and_then(|s| s.downcast_ref::<PersistenceFailure>())
            .is_some());
        let storage = find_storage_error(&commit_events_err).expect("StorageError in source chain");
        assert!(storage.detail.contains("injected commit failure"));
    }

    #[cfg(feature = "test-fixtures")]
    fn sample_creation_intent(
        did: &str,
        handle: &str,
        invite_code_required: bool,
        invite_code: Option<&str>,
    ) -> AccountCreationIntent {
        use crate::persistent_state::RepoHead;
        use crate::write_transaction::event::EventDraftKind;
        use neco_atproto_core::{Did, Handle};
        use neco_atproto_sync::PdsEventAuthScope;
        let did = Did::new(did).expect("did");
        let handle = Handle::new(handle).expect("handle");
        let account_bytes = serde_json::to_vec(&serde_json::json!({
            "did": did.as_str(),
            "handle": handle.as_str(),
            "passwordHash": "hash",
        }))
        .expect("account json");
        AccountCreationIntent {
            did: did.clone(),
            handle: handle.clone(),
            account_bytes,
            key_identity: "key-1".to_owned(),
            authority_receipt: b"{}".to_vec(),
            head: RepoHead {
                did: did.as_str().to_owned(),
                revision: "3jui7kd54zh2y".to_owned(),
                commit_cid: "bafyreigbtj4x7ip5legnfznufuopl4jaazrekfq2lak3hqdx22546l2k5q"
                    .to_owned(),
                reachable_blocks: Vec::new(),
            },
            block_cids: Vec::new(),
            event_drafts: vec![EventDraft {
                server_did: Did::new("did:web:pds.example").expect("server did"),
                pds_endpoint: "https://pds.example".to_owned(),
                sequenced_at: "2026-10-15T10:00:00Z".to_owned(),
                auth_scope: PdsEventAuthScope::PublicSync {
                    capability_identity: "cap-1".to_owned(),
                    declaration_revision: 1,
                },
                capability_identity: "cap-1".to_owned(),
                creation_intent_id: None,
                kind: EventDraftKind::Account {
                    did,
                    active: true,
                    status: None,
                    observation_revision: 1,
                },
            }],
            invite_settlement: if invite_code_required || invite_code.is_some() {
                InviteSettlement::Admit {
                    presented: invite_code.map(str::to_owned),
                    required: invite_code_required,
                }
            } else {
                InviteSettlement::None
            },
            consumed_at: "2026-10-15T10:00:00Z".to_owned(),
        }
    }

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn store_layer_account_reread_concurrency() {
        use crate::write_transaction::failure::Refusal;
        use neco_atproto_core::Did;

        let adapter = PdsStoreAdapter::new().expect("adapter");
        let (paused_tx, paused_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let adapter_t1 = adapter.clone();
        let t1 = std::thread::spawn(move || {
            let intent = sample_creation_intent("did:plc:reread1", "reread.test", false, None);
            crate::core::pause_at(crate::core::PausePoint::AccountAdmitted);
            let _ = paused_tx.send(());
            let _ = release_rx.recv();
            adapter_t1.transact(
                Operation::AccountCreation,
                TransactionTarget::Account(Did::new("did:plc:reread1").expect("did")),
                |view| decide_account_creation(view, &intent),
            )
        });
        paused_rx.recv().expect("paused at AccountAdmitted");
        let winner = adapter
            .transact(
                Operation::AccountCreation,
                TransactionTarget::Account(Did::new("did:plc:reread2").expect("did")),
                |view| {
                    let intent =
                        sample_creation_intent("did:plc:reread2", "reread.test", false, None);
                    decide_account_creation(view, &intent)
                },
            )
            .expect("winner transact");
        assert!(matches!(winner, Outcome::Admit(_)));
        release_tx.send(()).expect("release");
        let loser = t1.join().expect("join").expect("loser transact");
        assert!(matches!(
            loser,
            Outcome::Refuse(Refusal::HandleTaken { .. })
        ));
        let events = adapter
            .metadata_store()
            .expect("meta")
            .all_events()
            .expect("events");
        assert_eq!(events.len(), 1);
    }

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn store_layer_invite_single_use_concurrency_with_barrier() {
        use crate::admin::{InviteAdmission, InviteCodeRecord, InviteLedger};
        use crate::storage_ports::TABLE_INVITE_CODES;
        use crate::write_transaction::failure::Refusal;
        use neco_atproto_core::Did;
        use neco_atproto_server_core::context::InviteCodeRejection;

        let adapter = PdsStoreAdapter::new().expect("adapter");
        adapter
            .transact(
                Operation::InviteCodeCreation,
                TransactionTarget::Invite(InviteTarget::Candidates(vec![InviteCode(
                    "one-use-code".to_owned(),
                )])),
                |view| {
                    decide_invite_creation(
                        view,
                        &InviteCreationIntent {
                            candidates: vec!["one-use-code".to_owned()],
                            use_count: 1,
                            for_account: None,
                            created_at: "2026-10-15T10:00:00Z".to_owned(),
                        },
                    )
                },
            )
            .expect("create invite");

        let invites = InviteLedger::new(&adapter);
        let admission = InviteAdmission::Required {
            presented: Some("one-use-code".to_owned()),
        };
        invites
            .admit("did:plc:inv1", &admission)
            .expect("precheck 1")
            .expect("precheck 1 passes");
        invites
            .admit("did:plc:inv2", &admission)
            .expect("precheck 2")
            .expect("precheck 2 passes");

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let mut handles = Vec::new();
        for (idx, (did_s, handle_s)) in
            [("did:plc:inv1", "inv1.test"), ("did:plc:inv2", "inv2.test")]
                .into_iter()
                .enumerate()
        {
            let adapter_c = adapter.clone();
            let barrier_c = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                crate::core::pause_at(crate::core::PausePoint::AccountAdmitted);
                barrier_c.wait();
                let intent = sample_creation_intent(did_s, handle_s, true, Some("one-use-code"));
                let _ = idx;
                adapter_c
                    .transact(
                        Operation::AccountCreation,
                        TransactionTarget::Account(Did::new(did_s).expect("did")),
                        |view| decide_account_creation(view, &intent),
                    )
                    .expect("transact")
            }));
        }

        let r1 = handles.remove(0).join().expect("join 1");
        let r2 = handles.remove(0).join().expect("join 2");
        let outcomes = [r1, r2];
        let admitted = outcomes
            .iter()
            .filter(|o| matches!(o, Outcome::Admit(_)))
            .count();
        let no_uses = outcomes
            .iter()
            .filter(|o| {
                matches!(
                    o,
                    Outcome::Refuse(Refusal::InviteRefused {
                        rejection: InviteCodeRejection::Exhausted { .. },
                        ..
                    })
                )
            })
            .count();
        assert_eq!(admitted, 1);
        assert_eq!(no_uses, 1);
        let raw = adapter
            .metadata_store()
            .expect("meta")
            .get_kv(TABLE_INVITE_CODES, "one-use-code")
            .expect("get invite")
            .expect("present");
        let rec: InviteCodeRecord = serde_json::from_slice(&raw).expect("decode invite");
        assert_eq!(rec.available, 0);
        assert_eq!(rec.uses.len(), 1);
    }

    #[cfg(feature = "test-fixtures")]
    #[test]
    fn store_layer_invite_disable_interleaving() {
        use crate::admin::InviteCodeRecord;
        use crate::storage_ports::TABLE_INVITE_CODES;
        use crate::write_transaction::failure::Refusal;
        use neco_atproto_core::Did;
        use neco_atproto_server_core::context::InviteCodeRejection;

        for disable_first in [false, true] {
            let adapter = PdsStoreAdapter::new().expect("adapter");
            adapter
                .transact(
                    Operation::InviteCodeCreation,
                    TransactionTarget::Invite(InviteTarget::Candidates(vec![InviteCode(
                        "interleave-code".to_owned(),
                    )])),
                    |view| {
                        decide_invite_creation(
                            view,
                            &InviteCreationIntent {
                                candidates: vec!["interleave-code".to_owned()],
                                use_count: 3,
                                for_account: None,
                                created_at: "2026-10-15T10:00:00Z".to_owned(),
                            },
                        )
                    },
                )
                .expect("create invite");

            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let release_rx = Arc::new(Mutex::new(release_rx));
            let hook_hit = Arc::new(AtomicBool::new(false));
            let hook_hit_c = Arc::clone(&hook_hit);
            let target_tid = Arc::new(std::sync::OnceLock::new());
            let target_tid_hook = Arc::clone(&target_tid);
            let expected_point = if disable_first {
                crate::core::PausePoint::ConfirmationDecided
            } else {
                crate::core::PausePoint::InviteDecided
            };
            let _hook = crate::core::install_pause_hook(move |point| {
                let matches_thread = target_tid_hook
                    .get()
                    .is_some_and(|tid| *tid == std::thread::current().id());
                if matches_thread
                    && point == expected_point
                    && !hook_hit_c.swap(true, Ordering::SeqCst)
                {
                    let _ = entered_tx.send(());
                    let rx = release_rx.lock().expect("release rx lock");
                    let _ = rx.recv();
                }
            });

            let first_adapter = adapter.clone();
            let target_tid_first = Arc::clone(&target_tid);
            let first = std::thread::spawn(move || {
                let _ = target_tid_first.set(std::thread::current().id());
                if disable_first {
                    let res = first_adapter
                        .transact(
                            Operation::InviteCodeDisable,
                            TransactionTarget::Invite(InviteTarget::Request {
                                codes: vec![InviteCode("interleave-code".to_owned())],
                                accounts: Vec::new(),
                            }),
                            |view| {
                                decide_invite_disable(
                                    view,
                                    &InviteDisableIntent {
                                        codes: vec!["interleave-code".to_owned()],
                                        accounts: Vec::new(),
                                    },
                                )
                            },
                        )
                        .expect("disable");
                    matches!(res, Outcome::Admit(_))
                } else {
                    let intent = sample_creation_intent(
                        "did:plc:interleave1",
                        "interleave1.test",
                        true,
                        Some("interleave-code"),
                    );
                    let res = first_adapter
                        .transact(
                            Operation::AccountCreation,
                            TransactionTarget::Account(
                                Did::new("did:plc:interleave1").expect("did"),
                            ),
                            |view| decide_account_creation(view, &intent),
                        )
                        .expect("consume");
                    matches!(res, Outcome::Admit(_))
                }
            });

            entered_rx
                .recv()
                .expect("first paused at ConfirmationDecided");
            let second_adapter = adapter.clone();
            let second_done = Arc::new(AtomicBool::new(false));
            let second_done_c = Arc::clone(&second_done);
            let second = std::thread::spawn(move || {
                let outcome = if disable_first {
                    let intent = sample_creation_intent(
                        "did:plc:interleave2",
                        "interleave2.test",
                        true,
                        Some("interleave-code"),
                    );
                    let res = second_adapter
                        .transact(
                            Operation::AccountCreation,
                            TransactionTarget::Account(
                                Did::new("did:plc:interleave2").expect("did"),
                            ),
                            |view| decide_account_creation(view, &intent),
                        )
                        .expect("consume after disable");
                    matches!(
                        res,
                        Outcome::Refuse(Refusal::InviteRefused {
                            rejection: InviteCodeRejection::Disabled { .. },
                            ..
                        })
                    )
                } else {
                    let res = second_adapter
                        .transact(
                            Operation::InviteCodeDisable,
                            TransactionTarget::Invite(InviteTarget::Request {
                                codes: vec![InviteCode("interleave-code".to_owned())],
                                accounts: Vec::new(),
                            }),
                            |view| {
                                decide_invite_disable(
                                    view,
                                    &InviteDisableIntent {
                                        codes: vec!["interleave-code".to_owned()],
                                        accounts: Vec::new(),
                                    },
                                )
                            },
                        )
                        .expect("disable after consume");
                    matches!(res, Outcome::Admit(_))
                };
                second_done_c.store(true, Ordering::SeqCst);
                outcome
            });

            std::thread::sleep(std::time::Duration::from_millis(40));
            assert!(!second_done.load(Ordering::SeqCst));
            release_tx.send(()).expect("release first");
            assert!(first.join().expect("join first"));
            assert!(second.join().expect("join second"));

            let raw = adapter
                .metadata_store()
                .expect("meta")
                .get_kv(TABLE_INVITE_CODES, "interleave-code")
                .expect("get")
                .expect("present");
            let rec: InviteCodeRecord = serde_json::from_slice(&raw).expect("decode");
            assert_eq!(rec.available as usize + rec.uses.len(), 3);
            assert!(rec.disabled);

            let after_disable = adapter
                .transact(
                    Operation::AccountCreation,
                    TransactionTarget::Account(Did::new("did:plc:afterdis").expect("did")),
                    |view| {
                        let intent = sample_creation_intent(
                            "did:plc:afterdis",
                            "afterdis.test",
                            true,
                            Some("interleave-code"),
                        );
                        decide_account_creation(view, &intent)
                    },
                )
                .expect("post-disable consume");
            assert!(matches!(
                after_disable,
                Outcome::Refuse(Refusal::InviteRefused {
                    rejection: InviteCodeRejection::Disabled { .. },
                    ..
                })
            ));
        }
    }
}
