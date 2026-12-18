//! PDS integration tests.

use neco_atproto_server_core::json::JsonValueExt;
use std::any::TypeId;
use std::sync::Arc;

use crate::builder::{PdsBuilder, SdkPdsApp};
use crate::core::session_store_key;
use neco_atproto_core::Did;
use neco_atproto_server_core::context::{PdsContext, PdsContextTypedExt};
use necoherence::exact_json::JsonValue;

fn test_app() -> SdkPdsApp {
    PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
        .jwt_secret([42u8; 32])
        .set_extension::<usize>(7)
        .build_test_fixture()
}

fn test_post(text: &str) -> JsonValue {
    JsonValue::Obj(vec![
        (
            "$type".to_owned(),
            JsonValue::Str("app.bsky.feed.post".to_owned()),
        ),
        (
            "createdAt".to_owned(),
            JsonValue::Str("2026-10-15T00:00:00Z".to_owned()),
        ),
        ("text".to_owned(), JsonValue::Str(text.to_owned())),
    ])
}

fn authorize_test_repository(state: &mut crate::core::PdsCore, repo: &Did) {
    if state
        .store
        .get_account_by_did(repo.as_str())
        .expect("account lookup")
        .is_none()
    {
        state
            .prepare_test_account_key(repo)
            .expect("prepare repository key");
        state
            .store_account(&JsonValue::Obj(vec![
                ("did".into(), JsonValue::Str(repo.as_str().to_owned())),
                ("unique-handle".into(), JsonValue::Str("alice.test".into())),
                ("password-hash".into(), JsonValue::Str("hash".into())),
            ]))
            .expect("store account");
    }
    state
        .authorize_repository_write(repo, repo, "fixture-session")
        .expect("repository authority");
}

#[test]
fn builder_sets_extensions_on_pds_core() {
    let app = test_app();
    let state = app.state.lock().expect("state lock");
    assert_eq!(
        state
            .extension(TypeId::of::<usize>())
            .and_then(|v| v.downcast_ref::<usize>()),
        Some(&7)
    );
}

#[test]
fn production_builder_requires_repository_key_and_identity_ports() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let missing_key = PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
        .jwt_secret([42u8; 32])
        .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
        .data_dir(directory.path())
        .build_file();
    assert!(matches!(
        missing_key,
        Err(crate::core::PdsError::Internal(message))
            if message.to_string().contains("repository_key_port")
    ));

    let key_port =
        crate::signing::FileRepositoryKeyPort::open(directory.path().join("repository-keys"))
            .expect("key port");
    let missing_resolver = PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
        .jwt_secret([42u8; 32])
        .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
        .repository_key_port(Arc::new(key_port))
        .data_dir(directory.path())
        .build_file();
    assert!(matches!(
        missing_resolver,
        Err(crate::core::PdsError::Internal(message))
            if message.to_string().contains("identity_resolver")
    ));
}

#[test]
fn file_builder_rejects_stale_saved_signing_authority_on_startup() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let build = || {
        PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
            .jwt_secret([42u8; 32])
            .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
            .data_dir(directory.path())
            .build_file_test_fixture()
    };
    let app = build().expect("file PDS");
    {
        let mut state = app.state.lock().expect("state lock");
        let repo = Did::new("did:plc:alice").expect("repo DID");
        authorize_test_repository(&mut state, &repo);
        let persistent = state.store.persistent_clone().expect("persistent state");
        persistent
            .metadata_write()
            .put_kv(
                crate::storage_ports::TABLE_SIGNING_KEY_REFS,
                repo.as_str(),
                b"stale-key",
            )
            .expect("replace signing key ref");
    }
    drop(app);
    assert!(matches!(
        build(),
        Err(crate::core::PdsError::Internal(message))
            if message.to_string().contains("startup verification failed")
    ));
}

#[test]
fn account_session_and_blob_are_written_through_store_adapter() {
    let app = test_app();
    let mut state = app.state.lock().expect("state lock");
    let account = JsonValue::Obj(vec![
        ("did".into(), JsonValue::Str("did:plc:alice".into())),
        ("unique-handle".into(), JsonValue::Str("alice.test".into())),
        ("password-hash".into(), JsonValue::Str("hash".into())),
    ]);
    state
        .prepare_test_account_key(&Did::new("did:plc:alice").expect("DID"))
        .expect("prepare repository key");
    state.store_account(&account).expect("store account");

    assert!(state
        .store
        .get_account_by_did("did:plc:alice")
        .expect("stored account")
        .is_some());
    assert_eq!(
        state
            .store
            .resolve_handle("alice.test")
            .expect("handle index"),
        ["did:plc:alice"]
    );

    let (access, refresh) = state
        .issue_session_pair_for_did_str("did:plc:alice")
        .expect("issue token pair");
    assert!(state
        .store
        .get_session(&session_store_key(&access).expect("session key"))
        .expect("access credentials")
        .is_some());
    assert!(state
        .store
        .get_session(&session_store_key(&refresh).expect("session key"))
        .expect("refresh credentials")
        .is_some());

    let uploaded =
        PdsContextTypedExt::upload_blob(&mut *state, b"blob", "application/octet-stream")
            .expect("upload blob");
    assert_eq!(
        state
            .store
            .get_blob(uploaded.cid.as_str())
            .expect("stored blob")
            .as_deref(),
        Some(b"blob".as_ref())
    );
}

#[test]
fn account_transition_is_durable_and_retry_does_not_append_an_event() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let build = || {
        PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
            .jwt_secret([42u8; 32])
            .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
            .data_dir(directory.path())
            .build_file_test_fixture()
            .expect("file PDS")
    };
    let app = build();
    let expected_event_count;
    {
        let mut state = app.state.lock().expect("state lock");
        let did = Did::new("did:plc:alice").expect("did");
        authorize_test_repository(&mut state, &did);
        let persistent = state.store.persistent_clone().expect("persistent");
        let (before_event_count, before_account_bytes, before_events) = {
            (
                persistent.all_events().expect("events").len(),
                persistent
                    .get_account(did.as_str())
                    .expect("account")
                    .expect("before account"),
                persistent.all_events().expect("events"),
            )
        };
        expected_event_count = before_event_count + 1;
        let actor = crate::account_lifecycle::AccountActor::Owner { did: did.clone() };
        crate::account::transition_persistent_account(
            &mut state,
            &did,
            crate::account_lifecycle::AccountAction::Deactivate { delete_after: None },
            &actor,
            None,
            "2026-07-17T00:00:00Z",
        )
        .expect("deactivate");
        assert_eq!(
            state
                .store
                .persistent_clone()
                .expect("persistent")
                .all_events()
                .expect("events")
                .len(),
            before_event_count + 1
        );
        let persistent = state.store.persistent_clone().expect("persistent");
        assert!(persistent.get_account_journal().expect("journal").is_none());
        drop(persistent);
        crate::account::transition_persistent_account(
            &mut state,
            &did,
            crate::account_lifecycle::AccountAction::Deactivate { delete_after: None },
            &actor,
            None,
            "2026-07-17T00:00:00Z",
        )
        .expect("idempotent retry");
        assert_eq!(
            state
                .store
                .persistent_clone()
                .expect("persistent")
                .all_events()
                .expect("events")
                .len(),
            before_event_count + 1
        );
        let other_did = Did::new("did:plc:otheractor").expect("other did");
        assert!(crate::account::transition_persistent_account(
            &mut state,
            &did,
            crate::account_lifecycle::AccountAction::Deactivate { delete_after: None },
            &crate::account_lifecycle::AccountActor::Owner { did: other_did },
            None,
            "2026-07-17T00:00:00Z",
        )
        .is_err());
        assert!(crate::account::transition_persistent_account(
            &mut state,
            &did,
            crate::account_lifecycle::AccountAction::Deactivate { delete_after: None },
            &actor,
            None,
            "not-a-timestamp",
        )
        .is_err());
        let (after_events, account_bytes, authority_receipt) = {
            let persistent = state.store.persistent_clone().expect("persistent");
            (
                persistent.all_events().expect("events"),
                persistent
                    .get_account(did.as_str())
                    .expect("account")
                    .expect("account"),
                persistent
                    .get_did_document_receipt(did.as_str())
                    .expect("receipt")
                    .expect("authority receipt"),
            )
        };
        assert_eq!(after_events.len(), before_event_count + 1);
        let event = after_events.last().expect("account event").clone();
        let before_account: serde_json::Value =
            serde_json::from_slice(&before_account_bytes).expect("before account json");
        let before_declaration: crate::account_lifecycle::AccountDeclaration =
            serde_json::from_value(
                before_account
                    .get("stateDeclaration")
                    .cloned()
                    .expect("before stateDeclaration"),
            )
            .expect("before stateDeclaration decode");
        let crate::account_lifecycle::AccountTransitionOutcome::Applied {
            next: next_declaration,
            ..
        } = crate::account_lifecycle::transition_account(
            &before_declaration,
            &crate::account_lifecycle::AccountAction::Deactivate { delete_after: None },
            &actor,
            "2026-07-17T00:00:00Z",
        )
        .expect("transition outcome")
        else {
            panic!("expected applied deactivate transition");
        };
        let transition_receipt = crate::account::AccountTransitionReceipt::from_declarations(
            &before_declaration,
            &next_declaration,
            crate::account_lifecycle::AccountAction::Deactivate { delete_after: None },
            actor.capability_identity(),
            None,
            "2026-07-17T00:00:00Z",
        )
        .expect("transition receipt");
        for (path, replacement) in [
            (
                "/proof/Account/receipt_identity",
                serde_json::json!("different-receipt"),
            ),
            (
                "/proof/Account/event_identity",
                serde_json::json!("different-event"),
            ),
            ("/proof/Account/did", serde_json::json!("did:plc:different")),
            ("/proof/Account/observation_revision", serde_json::json!(99)),
            (
                "/proof/Account/payload_cid",
                serde_json::json!("different-payload"),
            ),
            (
                "/proof/Account/verifier_identity",
                serde_json::json!("different-verifier"),
            ),
            ("/proof/Account/verifier_version", serde_json::json!(2)),
        ] {
            let mut value = serde_json::to_value(&event).expect("event value");
            *value.pointer_mut(path).expect("account receipt field") = replacement;
            let mutation: crate::persistent_state::DurableEvent =
                serde_json::from_value(value).expect("event mutation");
            assert!(mutation.validate().is_err(), "mutation must fail: {path}");
        }
        let valid_journal = crate::persistent_state::AccountTransitionJournal::new(
            transition_receipt.clone(),
            did.as_str().to_owned(),
            account_bytes.clone(),
            authority_receipt.clone(),
            vec![event.clone()],
            std::collections::BTreeMap::new(),
        )
        .expect("valid account journal");
        for (path, replacement) in [
            (
                "/receipt/request_identity",
                serde_json::json!("other-request"),
            ),
            (
                "/receipt/actor_capability_identity",
                serde_json::json!("other-actor"),
            ),
            ("/receipt/action", serde_json::json!("Suspend")),
            (
                "/receipt/previous_availability/Available/receipt/endpoint",
                serde_json::json!("https://other.example"),
            ),
            (
                "/receipt/previous_observation_revision",
                serde_json::json!(9),
            ),
            (
                "/receipt/result_observation_revision",
                serde_json::json!(10),
            ),
            (
                "/receipt/transition_time",
                serde_json::json!("2026-07-17T00:00:01Z"),
            ),
            (
                "/receipt/availability/Unavailable/receipt/endpoint",
                serde_json::json!("https://other.example"),
            ),
            ("/did", serde_json::json!("did:plc:otheraccount")),
            ("/account_bytes/0", serde_json::json!(0)),
            ("/authority_receipt/0", serde_json::json!(0)),
            ("/events/0/payload/0", serde_json::json!(0)),
            ("/events/0/cursor/sequence", serde_json::json!(99)),
            ("/events/0/subject_revision", serde_json::json!("99")),
        ] {
            let mut value = serde_json::to_value(&valid_journal).expect("journal value");
            *value.pointer_mut(path).expect("journal field") = replacement;
            let mutation: crate::persistent_state::AccountTransitionJournal =
                serde_json::from_value(value).expect("journal mutation");
            assert!(mutation.validate().is_err(), "mutation must fail: {path}");
        }
        for stage in [
            crate::persistent_state::AccountJournalStage::Prepared,
            crate::persistent_state::AccountJournalStage::Published,
        ] {
            let recovery_directory = tempfile::tempdir().expect("recovery directory");
            let recovery_store =
                crate::persistent_state::PersistentStateStore::open(recovery_directory.path())
                    .expect("recovery store");
            let mut seed_ops = Vec::new();
            for ev in &before_events {
                let id = ev.identity().expect("ev identity");
                let bytes = crate::event_codec::encode_event(ev).expect("encode ev");
                seed_ops.push(crate::storage_ports::MetadataBatchOp::ImportEvent {
                    seq: ev.cursor(),
                    identity: id.clone(),
                    bytes,
                });
                seed_ops.push(
                    crate::storage_ports::MetadataBatchOp::PutEventIdentityIndex {
                        identity: id,
                        seq: ev.cursor(),
                    },
                );
            }
            if !seed_ops.is_empty() {
                recovery_store
                    .metadata_write()
                    .apply_batch(&seed_ops)
                    .expect("seed events");
            }
            if matches!(
                stage,
                crate::persistent_state::AccountJournalStage::Prepared
            ) {
                recovery_store
                    .metadata_write()
                    .put_account_with_handle(did.as_str(), "alice.test", &before_account_bytes)
                    .expect("seed before account");
            } else {
                recovery_store
                    .metadata_write()
                    .put_account_with_handle(did.as_str(), "alice.test", &account_bytes)
                    .expect("seed after account");
                let id = event.identity().expect("event identity");
                let bytes = crate::event_codec::encode_event(&event).expect("encode event");
                recovery_store
                    .metadata_write()
                    .apply_batch(&[
                        crate::storage_ports::MetadataBatchOp::ImportEvent {
                            seq: event.cursor(),
                            identity: id.clone(),
                            bytes,
                        },
                        crate::storage_ports::MetadataBatchOp::PutEventIdentityIndex {
                            identity: id,
                            seq: event.cursor(),
                        },
                    ])
                    .expect("seed after event");
            }
            let mut journal = crate::persistent_state::AccountTransitionJournal::new(
                transition_receipt.clone(),
                did.as_str().to_owned(),
                account_bytes.clone(),
                authority_receipt.clone(),
                vec![event.clone()],
                std::collections::BTreeMap::new(),
            )
            .expect("account journal");
            journal.set_stage(stage);
            let journal_bytes = serde_json::to_vec(&journal).expect("encode crash journal");
            recovery_store
                .metadata_write()
                .put_kv(
                    crate::storage_ports::TABLE_JOURNALS,
                    crate::persistent_state::JOURNAL_KEY_ACCOUNT,
                    &journal_bytes,
                )
                .expect("write crash journal");
            drop(recovery_store);
            let recovered = crate::store_adapter::PdsStoreAdapter::open(recovery_directory.path())
                .expect("recover account transition");
            assert_eq!(
                recovered
                    .get_account_by_did(did.as_str())
                    .expect("recovered account"),
                Some(account_bytes.clone())
            );
            assert_eq!(
                recovered
                    .read(|view| view.all_events())
                    .expect("read")
                    .expect("recovered events")
                    .len(),
                before_event_count + 1
            );
            assert!(recovered
                .read(|view| view.get_kv(
                    crate::storage_ports::TABLE_JOURNALS,
                    crate::persistent_state::JOURNAL_KEY_ACCOUNT,
                ))
                .expect("read")
                .expect("journal")
                .is_none());
        }
    }
    drop(app);
    let reopened = crate::persistent_state::PersistentStateStore::open(directory.path())
        .expect("reopen persistent state");
    assert_eq!(
        reopened.all_events().expect("reopened events").len(),
        expected_event_count
    );
    assert!(reopened.get_account_journal().expect("journal").is_none());
}

#[test]
fn account_delete_crash_recovery_removes_sessions_and_one_use_token_atomically() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
        .jwt_secret([42u8; 32])
        .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
        .data_dir(directory.path())
        .build_file_test_fixture()
        .expect("file PDS");
    let mut state = app.state.lock().expect("state lock");
    let did = Did::new("did:plc:deletecrash").expect("did");
    authorize_test_repository(&mut state, &did);
    let (access, refresh) = state
        .issue_session_pair_for_did_str(did.as_str())
        .expect("session pair");
    let token_identity = session_store_key("one-use-deletion-token").expect("session key");
    let deletion_token_record = crate::account::EmailTokenRecord {
        consumed: false,
        did: did.as_str().to_owned(),
        token_identity: token_identity.clone(),
        issued_at: 1,
        expires_at: u64::MAX,
        request_revision: 1,
    };
    {
        let token_bytes =
            serde_json::to_vec(&deletion_token_record).expect("encode deletion token");
        let persistent = state.store.persistent_clone().expect("persistent");
        persistent
            .metadata_write()
            .put_kv(
                crate::storage_ports::TABLE_ACCOUNT_DELETION_TOKENS,
                did.as_str(),
                &token_bytes,
            )
            .expect("deletion token");
    }
    let (before_account_bytes, before_sessions, before_events) = {
        let persistent = state.store.persistent_clone().expect("persistent");
        (
            persistent
                .get_account(did.as_str())
                .expect("account")
                .expect("before account"),
            persistent
                .sessions_for_did(did.as_str())
                .expect("before sessions"),
            persistent.all_events().expect("before events"),
        )
    };
    let previous_decl: crate::account_lifecycle::AccountDeclaration = serde_json::from_value(
        serde_json::from_slice::<serde_json::Value>(&before_account_bytes)
            .expect("account json")
            .get("stateDeclaration")
            .cloned()
            .expect("stateDeclaration"),
    )
    .expect("stateDeclaration decode");
    let action = crate::account_lifecycle::AccountAction::Delete;
    let actor = crate::account_lifecycle::AccountActor::Owner { did: did.clone() };
    let crate::account_lifecycle::AccountTransitionOutcome::Applied {
        next: next_decl, ..
    } = crate::account_lifecycle::transition_account(
        &previous_decl,
        &action,
        &actor,
        "2026-07-17T00:00:00Z",
    )
    .expect("delete outcome")
    else {
        panic!("expected applied delete transition");
    };
    let transition = crate::account::AccountTransitionReceipt::from_declarations(
        &previous_decl,
        &next_decl,
        action.clone(),
        actor.capability_identity(),
        Some(token_identity.clone()),
        "2026-07-17T00:00:00Z",
    )
    .expect("delete transition");
    crate::account::transition_persistent_account(
        &mut state,
        &did,
        action,
        &actor,
        Some(token_identity),
        "2026-07-17T00:00:00Z",
    )
    .expect("delete account");
    let (after_account_bytes, after_authority_receipt, after_events, after_sessions, has_token) = {
        let persistent = state.store.persistent_clone().expect("persistent");
        (
            persistent
                .get_account(did.as_str())
                .expect("account")
                .expect("after account"),
            persistent
                .get_did_document_receipt(did.as_str())
                .expect("receipt")
                .expect("authority receipt"),
            persistent.all_events().expect("after events"),
            persistent
                .sessions_for_did(did.as_str())
                .expect("after sessions"),
            persistent
                .get_account_deletion_token(did.as_str())
                .expect("token")
                .is_some(),
        )
    };
    let deletion_session_keys = [
        session_store_key(&access).expect("session key"),
        session_store_key(&refresh).expect("session key"),
    ];
    let revoked_sessions = deletion_session_keys
        .iter()
        .map(|key| {
            (
                key.clone(),
                before_sessions.get(key).expect("session bytes").clone(),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let delete_event = after_events.last().expect("account event").clone();
    let valid_delete_journal = crate::persistent_state::AccountTransitionJournal::new(
        transition.clone(),
        did.as_str().to_owned(),
        after_account_bytes.clone(),
        after_authority_receipt.clone(),
        vec![delete_event.clone()],
        revoked_sessions.clone(),
    )
    .expect("delete journal");
    crate::persistent_state::AccountTransitionJournal::new(
        transition.clone(),
        did.as_str().to_owned(),
        after_account_bytes.clone(),
        after_authority_receipt.clone(),
        vec![delete_event.clone()],
        std::collections::BTreeMap::new(),
    )
    .expect("delete journal with an empty session inventory");
    let first_key = deletion_session_keys.first().expect("session key");
    {
        let mut value = serde_json::to_value(&valid_delete_journal).expect("journal value");
        let inventory = value
            .pointer_mut("/receipt/publication/revoked_sessions")
            .and_then(serde_json::Value::as_object_mut)
            .expect("session inventory");
        let mut session: serde_json::Value = serde_json::from_slice(
            revoked_sessions
                .get(first_key)
                .expect("existing session bytes"),
        )
        .expect("session");
        session
            .as_object_mut()
            .expect("session object")
            .insert("did".to_owned(), "did:plc:otheraccount".into());
        inventory.insert(
            "other-account-session-key".to_owned(),
            serde_json::to_value(serde_json::to_vec(&session).expect("session bytes"))
                .expect("session bytes value"),
        );
        let mutated_inventory =
            serde_json::from_value::<std::collections::BTreeMap<String, Vec<u8>>>(
                serde_json::Value::Object(inventory.clone()),
            )
            .expect("mutated session inventory");
        *value
            .pointer_mut("/receipt/publication/revoked_session_inventory_identity")
            .expect("session inventory identity") =
            crate::account::session_inventory_identity(&mutated_inventory)
                .expect("session inventory identity")
                .into();
        let mutation_journal: crate::persistent_state::AccountTransitionJournal =
            serde_json::from_value(value).expect("mutation journal");
        assert!(mutation_journal.validate().is_err());
    }
    assert!(deletion_session_keys
        .iter()
        .all(|key| before_sessions.contains_key(key) && !after_sessions.contains_key(key)));
    assert!(!has_token);
    for stage in [
        crate::persistent_state::AccountJournalStage::Prepared,
        crate::persistent_state::AccountJournalStage::Published,
    ] {
        let recovery_directory = tempfile::tempdir().expect("recovery directory");
        let recovery_store =
            crate::persistent_state::PersistentStateStore::open(recovery_directory.path())
                .expect("recovery store");
        let mut seed_ops = Vec::new();
        for ev in &before_events {
            let id = ev.identity().expect("ev identity");
            let bytes = crate::event_codec::encode_event(ev).expect("encode ev");
            seed_ops.push(crate::storage_ports::MetadataBatchOp::ImportEvent {
                seq: ev.cursor(),
                identity: id.clone(),
                bytes,
            });
            seed_ops.push(
                crate::storage_ports::MetadataBatchOp::PutEventIdentityIndex {
                    identity: id,
                    seq: ev.cursor(),
                },
            );
        }
        if !seed_ops.is_empty() {
            recovery_store
                .metadata_write()
                .apply_batch(&seed_ops)
                .expect("seed event");
        }
        if stage == crate::persistent_state::AccountJournalStage::Prepared {
            recovery_store
                .metadata_write()
                .put_account_with_handle(did.as_str(), "alice.test", &before_account_bytes)
                .expect("seed before account");
            for (k, v) in &before_sessions {
                recovery_store
                    .metadata_write()
                    .put_session_for_did(did.as_str(), k, v)
                    .expect("seed session");
            }
            let token_bytes =
                serde_json::to_vec(&deletion_token_record).expect("encode deletion token");
            recovery_store
                .metadata_write()
                .put_kv(
                    crate::storage_ports::TABLE_ACCOUNT_DELETION_TOKENS,
                    did.as_str(),
                    &token_bytes,
                )
                .expect("seed token");
        } else {
            recovery_store
                .metadata_write()
                .put_account_with_handle(did.as_str(), "alice.test", &after_account_bytes)
                .expect("seed after account");
            let id = delete_event.identity().expect("delete event identity");
            let bytes =
                crate::event_codec::encode_event(&delete_event).expect("encode delete event");
            recovery_store
                .metadata_write()
                .apply_batch(&[
                    crate::storage_ports::MetadataBatchOp::ImportEvent {
                        seq: delete_event.cursor(),
                        identity: id.clone(),
                        bytes,
                    },
                    crate::storage_ports::MetadataBatchOp::PutEventIdentityIndex {
                        identity: id,
                        seq: delete_event.cursor(),
                    },
                ])
                .expect("seed delete event");
        }
        let mut journal = valid_delete_journal.clone();
        journal.set_stage(stage);
        let journal_bytes = serde_json::to_vec(&journal).expect("encode crash journal");
        recovery_store
            .metadata_write()
            .put_kv(
                crate::storage_ports::TABLE_JOURNALS,
                crate::persistent_state::JOURNAL_KEY_ACCOUNT,
                &journal_bytes,
            )
            .expect("crash journal");
        drop(recovery_store);
        let recovered = crate::store_adapter::PdsStoreAdapter::open(recovery_directory.path())
            .expect("recover deletion");
        assert!(deletion_session_keys
            .iter()
            .all(|key| recovered.get_session(key).expect("session").is_none()));
        assert!(recovered
            .read(|view| view.get_kv(
                crate::storage_ports::TABLE_ACCOUNT_DELETION_TOKENS,
                did.as_str(),
            ))
            .expect("read")
            .expect("token")
            .is_none());
        assert!(recovered
            .read(|view| view.get_kv(
                crate::storage_ports::TABLE_JOURNALS,
                crate::persistent_state::JOURNAL_KEY_ACCOUNT,
            ))
            .expect("read")
            .expect("journal")
            .is_none());
    }
}

#[test]
fn activation_receipt_cross_binds_identity_account_and_repository_events() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
        .jwt_secret([42u8; 32])
        .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
        .data_dir(directory.path())
        .build_file_test_fixture()
        .expect("file PDS");
    let did = Did::new("did:plc:alice").expect("did");
    {
        let mut state = app.state.lock().expect("state lock");
        authorize_test_repository(&mut state, &did);
        state
            .create_record(
                &did,
                "app.bsky.feed.post",
                Some("activation"),
                &test_post("activation"),
                neco_atproto_repo::commit_manager::ValidateMode::Disabled,
                None,
            )
            .expect("activation repository head");
        crate::account::transition_persistent_account(
            &mut state,
            &did,
            crate::account_lifecycle::AccountAction::Deactivate { delete_after: None },
            &crate::account_lifecycle::AccountActor::Owner { did: did.clone() },
            None,
            "2026-07-17T00:00:00Z",
        )
        .expect("deactivate");
    }
    let action_receipt = {
        use crate::account::AccountLifecycleAdministrationPort;
        let mut state = app.state.lock().expect("state lock");
        crate::account::account_lifecycle_administration(&mut state)
            .activate(&did, "activation-receipt-test", "2026-07-17T00:00:01Z")
            .expect("activate through administration port")
    };
    assert_eq!(action_receipt.did(), did.as_str());
    assert!(!action_receipt.transition_request_identity().is_empty());
    assert!(!action_receipt.identity().is_empty());
    let state = app.state.lock().expect("state lock");
    let persistent = state.store.persistent_clone().expect("persistent");
    let receipt = persistent
        .get_activation_event_receipt(action_receipt.transition_request_identity())
        .expect("receipt lookup")
        .expect("activation receipt");
    assert_eq!(receipt, action_receipt);
    let events = persistent.all_events().expect("events");
    assert_eq!(
        events
            .iter()
            .rev()
            .take(3)
            .map(|event| event.kind())
            .collect::<Vec<_>>(),
        vec!["#commit", "#account", "#identity"]
    );
    assert_eq!(
        persistent
            .all_activation_event_receipts()
            .expect("all receipts")
            .len(),
        1
    );
}

#[test]
fn account_administration_port_uses_the_durable_transition_path() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
        .jwt_secret([42u8; 32])
        .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
        .data_dir(directory.path())
        .build_file_test_fixture()
        .expect("file PDS");
    let did = Did::new("did:plc:alice").expect("did");
    let event_count = {
        let mut state = app.state.lock().expect("state lock");
        authorize_test_repository(&mut state, &did);
        state
            .store
            .persistent_clone()
            .expect("persistent")
            .all_events()
            .expect("events")
            .len()
    };
    {
        use crate::account::AccountLifecycleAdministrationPort;
        let mut state = app.state.lock().expect("state lock");
        let mut port = crate::account::account_lifecycle_administration(&mut state);
        port.suspend(&did, "moderation-capability", "2026-07-17T00:00:00Z")
            .expect("suspend account");
        port.takedown(&did, "moderation-capability", "2026-07-17T00:00:01Z")
            .expect("takedown account");
    }
    let state = app.state.lock().expect("state lock");
    let durable = state.store.persistent_clone().expect("persistent");
    assert_eq!(durable.all_events().expect("events").len(), event_count + 2);
    assert_eq!(
        durable
            .all_account_transition_receipts()
            .expect("receipts")
            .len(),
        2
    );
    let account: serde_json::Value = serde_json::from_slice(
        &durable
            .get_account(did.as_str())
            .expect("account lookup")
            .expect("account"),
    )
    .expect("account json");
    let declaration: crate::account_lifecycle::AccountDeclaration = serde_json::from_value(
        account
            .get("stateDeclaration")
            .cloned()
            .expect("stateDeclaration"),
    )
    .expect("stateDeclaration decode");
    let availability =
        crate::account_lifecycle::derive_availability(&declaration).expect("derive availability");
    assert!(declaration.suspended);
    assert!(declaration.takedown.is_some());
    assert_eq!(
        availability
            .status()
            .map(crate::account::PreservedAccountStatus::as_wire),
        Some("takendown")
    );
}

#[test]
fn file_builder_restores_account_session_and_blob() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let build = || {
        PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
            .jwt_secret([42u8; 32])
            .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
            .data_dir(directory.path())
            .build_file_test_fixture()
            .expect("file PDS")
    };
    let app = build();
    let (access, blob_cid) = {
        let mut state = app.state.lock().expect("state lock");
        state
            .prepare_test_account_key(&Did::new("did:plc:alice").expect("DID"))
            .expect("prepare repository key");
        state
            .store_account(&JsonValue::Obj(vec![
                ("did".into(), JsonValue::Str("did:plc:alice".into())),
                ("unique-handle".into(), JsonValue::Str("alice.test".into())),
                ("password-hash".into(), JsonValue::Str("hash".into())),
            ]))
            .expect("store account");
        let (access, _) = state
            .issue_session_pair_for_did_str("did:plc:alice")
            .expect("issue session");
        let blob = PdsContextTypedExt::upload_blob(
            &mut *state,
            b"persistent blob",
            "application/octet-stream",
        )
        .expect("upload blob");
        let repo = Did::new("did:plc:alice").expect("repo DID");
        authorize_test_repository(&mut state, &repo);
        state
            .create_record(
                &repo,
                "app.bsky.feed.post",
                Some("persistent"),
                &test_post("persistent record"),
                neco_atproto_repo::commit_manager::ValidateMode::Disabled,
                None,
            )
            .expect("create persistent record");
        (access, blob.cid)
    };
    drop(app);

    let reopened = build();
    let state = reopened.state.lock().expect("state lock");
    assert!(state
        .store
        .get_account_by_did("did:plc:alice")
        .expect("account lookup")
        .is_some());
    assert_eq!(
        state
            .did_for_session_token(&access, None)
            .expect("restored session"),
        "did:plc:alice"
    );
    assert_eq!(
        PdsContextTypedExt::get_blob(&*state, &blob_cid).expect("restored blob"),
        b"persistent blob"
    );
    let record = state
        .get_record(
            &Did::new("did:plc:alice").expect("repo DID"),
            "app.bsky.feed.post",
            "persistent",
        )
        .expect("restored record");
    assert_eq!(
        record
            .get("value")
            .and_then(|value| value.get("text"))
            .and_then(JsonValue::as_str),
        Some("persistent record")
    );
}

#[test]
fn file_builder_rejects_corrupted_repository_block_file() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let build = || {
        PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
            .jwt_secret([42u8; 32])
            .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
            .data_dir(directory.path())
            .build_file_test_fixture()
    };
    let app = build().expect("file PDS");
    let commit_cid = {
        let mut state = app.state.lock().expect("state lock");
        let repo = Did::new("did:plc:alice").expect("repo DID");
        authorize_test_repository(&mut state, &repo);
        state
            .create_record(
                &repo,
                "app.bsky.feed.post",
                Some("corrupt"),
                &test_post("record"),
                neco_atproto_repo::commit_manager::ValidateMode::Disabled,
                None,
            )
            .expect("create record");
        state.repos["did:plc:alice"]
            .state
            .commit_manager()
            .head()
            .expect("head")
            .0
            .as_str()
            .to_owned()
    };
    drop(app);
    std::fs::write(
        directory
            .path()
            .join("repository-blocks")
            .join(&commit_cid[..2])
            .join(&commit_cid),
        b"corrupt",
    )
    .expect("corrupt block");
    assert!(build().is_err());
}

#[cfg(unix)]
struct DirectoryPermissionGuard {
    path: std::path::PathBuf,
    restore: std::fs::Permissions,
}

#[cfg(unix)]
impl Drop for DirectoryPermissionGuard {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.path, self.restore.clone());
    }
}

#[cfg(unix)]
fn readonly_directory_denies_writes() -> bool {
    use std::os::unix::fs::PermissionsExt;

    let probe = match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(_) => return false,
    };
    if std::fs::set_permissions(probe.path(), std::fs::Permissions::from_mode(0o500)).is_err() {
        return false;
    }
    let denied = std::fs::File::create(probe.path().join("probe")).is_err();
    let _ = std::fs::set_permissions(probe.path(), std::fs::Permissions::from_mode(0o700));
    denied
}

#[test]
fn durable_publish_permission_failure_rolls_back_same_process_repository() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
        .jwt_secret([42u8; 32])
        .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
        .data_dir(directory.path())
        .build_file_test_fixture()
        .expect("file PDS");
    let repo = Did::new("did:plc:alice").expect("repo DID");
    let mut state = app.state.lock().expect("state lock");
    authorize_test_repository(&mut state, &repo);
    state
        .create_record(
            &repo,
            "app.bsky.feed.post",
            Some("base"),
            &test_post("base"),
            neco_atproto_repo::commit_manager::ValidateMode::Disabled,
            None,
        )
        .expect("base write");
    let old_head = state.repos[repo.as_str()]
        .state
        .commit_manager()
        .head()
        .expect("head")
        .0
        .clone();

    state
        .store
        .fail_next_event_commit
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let failed = state.create_record(
        &repo,
        "app.bsky.feed.post",
        Some("denied"),
        &test_post("denied"),
        neco_atproto_repo::commit_manager::ValidateMode::Disabled,
        None,
    );
    assert!(failed.is_err());
    assert_eq!(
        state.repos[repo.as_str()]
            .state
            .commit_manager()
            .head()
            .expect("head")
            .0,
        &old_head
    );
    assert!(matches!(
        state.get_record(&repo, "app.bsky.feed.post", "denied"),
        Err(neco_atproto_server_core::context::PdsContextError::NotFound)
    ));
    state
        .create_record(
            &repo,
            "app.bsky.feed.post",
            Some("after"),
            &test_post("after"),
            neco_atproto_repo::commit_manager::ValidateMode::Disabled,
            None,
        )
        .expect("write after rollback");
    assert!(matches!(
        state.get_record(&repo, "app.bsky.feed.post", "denied"),
        Err(neco_atproto_server_core::context::PdsContextError::NotFound)
    ));
}

#[cfg(unix)]
#[test]
fn repository_block_flush_failure_keeps_h1_in_process_and_after_restart() {
    use std::os::unix::fs::PermissionsExt;

    if !readonly_directory_denies_writes() {
        return;
    }

    let directory = tempfile::tempdir().expect("temporary directory");
    let build = || {
        PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
            .jwt_secret([42u8; 32])
            .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
            .data_dir(directory.path())
            .build_file_test_fixture()
    };
    let app = build().expect("file PDS");
    let repo = Did::new("did:plc:alice").expect("repo DID");
    let h1 = {
        let mut state = app.state.lock().expect("state lock");
        authorize_test_repository(&mut state, &repo);
        state
            .create_record(
                &repo,
                "app.bsky.feed.post",
                Some("h1"),
                &test_post("h1"),
                neco_atproto_repo::commit_manager::ValidateMode::Disabled,
                None,
            )
            .expect("H1");
        state.repos[repo.as_str()]
            .state
            .commit_manager()
            .head()
            .expect("head")
            .0
            .clone()
    };
    let block_directory = directory.path().join("repository-blocks");
    {
        let mut guards = Vec::new();
        for entry in std::fs::read_dir(&block_directory).expect("read shard dirs") {
            let path = entry.expect("shard entry").path();
            if path.is_dir() {
                guards.push(DirectoryPermissionGuard {
                    path: path.clone(),
                    restore: std::fs::Permissions::from_mode(0o700),
                });
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500))
                    .expect("deny shard writes");
            }
        }
        let _guard = DirectoryPermissionGuard {
            path: block_directory.clone(),
            restore: std::fs::Permissions::from_mode(0o700),
        };
        std::fs::set_permissions(&block_directory, std::fs::Permissions::from_mode(0o500))
            .expect("deny block writes");
        let mut state = app.state.lock().expect("state lock");
        for rkey in ["h2", "h3"] {
            assert!(state
                .create_record(
                    &repo,
                    "app.bsky.feed.post",
                    Some(rkey),
                    &test_post(rkey),
                    neco_atproto_repo::commit_manager::ValidateMode::Disabled,
                    None,
                )
                .is_err());
            assert_eq!(
                state.repos[repo.as_str()]
                    .state
                    .commit_manager()
                    .head()
                    .expect("head")
                    .0,
                &h1
            );
            assert!(matches!(
                state.get_record(&repo, "app.bsky.feed.post", rkey),
                Err(neco_atproto_server_core::context::PdsContextError::NotFound)
            ));
        }
        assert!(state.get_record(&repo, "app.bsky.feed.post", "h1").is_ok());
    }
    drop(app);

    let reopened = build().expect("reopen H1");
    let state = reopened.state.lock().expect("state lock");
    assert_eq!(
        state.repos[repo.as_str()]
            .state
            .commit_manager()
            .head()
            .expect("head")
            .0,
        &h1
    );
    assert!(state.get_record(&repo, "app.bsky.feed.post", "h1").is_ok());
    assert!(matches!(
        state.get_record(&repo, "app.bsky.feed.post", "h2"),
        Err(neco_atproto_server_core::context::PdsContextError::NotFound)
    ));
}

#[test]
fn durable_publish_closure_failure_rolls_back_head_records_and_pending_blocks() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
        .jwt_secret([42u8; 32])
        .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
        .data_dir(directory.path())
        .build_file_test_fixture()
        .expect("file PDS");
    let repo = Did::new("did:plc:alice").expect("repo DID");
    let mut state = app.state.lock().expect("state lock");
    authorize_test_repository(&mut state, &repo);
    state
        .create_record(
            &repo,
            "app.bsky.feed.post",
            Some("base"),
            &test_post("base"),
            neco_atproto_repo::commit_manager::ValidateMode::Disabled,
            None,
        )
        .expect("base write");
    let old_head = state.repos[repo.as_str()]
        .state
        .commit_manager()
        .head()
        .expect("head")
        .0
        .clone();
    state.repository_failure_injection =
        Some(crate::core::RepositoryFailureInjection::CorruptPendingCommit);
    assert!(state
        .create_record(
            &repo,
            "app.bsky.feed.post",
            Some("corrupt"),
            &test_post("corrupt"),
            neco_atproto_repo::commit_manager::ValidateMode::Disabled,
            None,
        )
        .is_err());
    assert_eq!(
        state.repos[repo.as_str()]
            .state
            .commit_manager()
            .head()
            .expect("head")
            .0,
        &old_head
    );
    assert!(matches!(
        state.get_record(&repo, "app.bsky.feed.post", "corrupt"),
        Err(neco_atproto_server_core::context::PdsContextError::NotFound)
    ));
    state
        .create_record(
            &repo,
            "app.bsky.feed.post",
            Some("after"),
            &test_post("after"),
            neco_atproto_repo::commit_manager::ValidateMode::Disabled,
            None,
        )
        .expect("write after rollback");
    assert!(matches!(
        state.get_record(&repo, "app.bsky.feed.post", "corrupt"),
        Err(neco_atproto_server_core::context::PdsContextError::NotFound)
    ));
}

#[test]
fn record_admission_maps_to_invalid_request_with_source() {
    use neco_atproto_core::{Nsid, RecordKey};
    use neco_atproto_repo::mutation::MutationError;
    use neco_atproto_repo::record::{
        RecordAdmissionCondition, RecordAdmissionError, RepositoryPath,
    };
    use neco_atproto_server_core::context::PdsContextError;
    use std::error::Error;

    let (_, cid) = neco_atproto_server_core::dag_cbor::encode_record(&JsonValue::Obj(vec![(
        "text".to_owned(),
        JsonValue::Str("missing type".to_owned()),
    )]))
    .expect("encode record");
    let path = RepositoryPath::new(
        &Nsid::new("app.bsky.feed.post").expect("collection"),
        &RecordKey::new("test").expect("record key"),
    );
    let error = crate::core::mutation_err(MutationError::RecordAdmission {
        path: path.clone(),
        cause: Box::new(RecordAdmissionError {
            cid: cid.clone(),
            condition: RecordAdmissionCondition::TypeRequired,
        }),
    });
    assert!(matches!(&error, PdsContextError::InvalidRequest(_)));
    let source = error
        .source()
        .expect("server failure")
        .source()
        .expect("mutation source");
    let mutation = source
        .downcast_ref::<MutationError>()
        .expect("original mutation");
    assert!(
        matches!(mutation, MutationError::RecordAdmission { path: actual, cause }
        if actual == &path && cause.cid == cid && cause.condition == RecordAdmissionCondition::TypeRequired)
    );
    let admission = source
        .source()
        .expect("record admission source")
        .downcast_ref::<RecordAdmissionError>()
        .expect("original admission");
    assert_eq!(admission.condition, RecordAdmissionCondition::TypeRequired);
}

#[test]
fn production_authority_mutations_are_distinguished_on_startup() {
    use crate::signing::FileRepositoryKeyPort;
    use neco_atproto_identity::resolver::{ResolutionEnvironment, ResolvingIdentity};

    let directory = tempfile::tempdir().expect("temporary directory");
    let plc_directory = crate::builder::testing::FixturePlcDirectory::default();
    let build = |dir: &std::path::Path| {
        let key_port = FileRepositoryKeyPort::open(dir.join("repository-keys")).expect("key port");
        PdsBuilder::new(Did::new("did:web:localhost").expect("did"))
            .jwt_secret([42u8; 32])
            .pds_endpoint("https://pds.test")
            .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
            .repository_key_port(Arc::new(key_port))
            .identity_resolver(Arc::new(std::sync::Mutex::new(ResolvingIdentity::new(
                plc_directory.clone(),
                ResolutionEnvironment::Development,
            ))))
            .plc_directory(Arc::new(plc_directory.clone()))
            .data_dir(dir)
            .build_file()
    };
    let app = build(directory.path()).expect("file PDS");
    let did = {
        let mut state = app.state.lock().expect("state lock");
        let created = crate::operations::PdsOperations { pds: &mut *state }
            .execute(
                "com.atproto.server.createAccount",
                JsonValue::Obj(vec![
                    ("handle".into(), JsonValue::Str("alice.test".into())),
                    (
                        "password".into(),
                        JsonValue::Str("correct horse battery staple".into()),
                    ),
                ]),
            )
            .expect("createAccount");
        let did_str = created
            .get("did")
            .and_then(JsonValue::as_str)
            .expect("did")
            .to_owned();
        Did::new(did_str).expect("did")
    };
    drop(app);

    fn copy_dir(src: &std::path::Path, dst: &std::path::Path) {
        std::fs::create_dir_all(dst).expect("mkdir");
        for entry in std::fs::read_dir(src).expect("readdir") {
            let entry = entry.expect("entry");
            let target = dst.join(entry.file_name());
            if entry.file_type().expect("ft").is_dir() {
                copy_dir(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).expect("copy");
            }
        }
    }

    for mutation in [
        "account-revision",
        "lifecycle",
        "missing-reference",
        "missing-receipt",
        "receipt-did",
        "receipt-key-identity",
        "receipt-did-key",
        "receipt-document-revision",
        "receipt-document-cid",
        "receipt-account-revision",
        "receipt-lifecycle-revision",
    ] {
        let copy = tempfile::tempdir().expect("copy");
        copy_dir(directory.path(), copy.path());
        let copied =
            crate::persistent_state::PersistentStateStore::open(copy.path()).expect("copied store");
        if matches!(mutation, "account-revision" | "lifecycle") {
            let account_bytes = copied
                .get_account(did.as_str())
                .expect("account lookup")
                .expect("account bytes");
            let mut account: serde_json::Value =
                serde_json::from_slice(&account_bytes).expect("account JSON");
            if mutation == "account-revision" {
                account["stateDeclaration"]["receipt"]["observation_revision"] =
                    serde_json::json!(2);
            } else {
                account["stateDeclaration"]["suspended"] = serde_json::json!(true);
            }
            copied
                .metadata_write()
                .put_kv(
                    crate::storage_ports::TABLE_ACCOUNTS,
                    did.as_str(),
                    &serde_json::to_vec(&account).expect("account encode"),
                )
                .expect("write mutated account");
        } else if mutation == "missing-reference" {
            copied
                .metadata_write()
                .delete_kv(crate::storage_ports::TABLE_SIGNING_KEY_REFS, did.as_str())
                .expect("delete key ref");
        } else if mutation == "missing-receipt" {
            copied
                .metadata_write()
                .delete_kv(crate::storage_ports::TABLE_DID_DOC_RECEIPTS, did.as_str())
                .expect("delete receipt");
        } else {
            let receipt_bytes = copied
                .get_did_document_receipt(did.as_str())
                .expect("receipt lookup")
                .expect("receipt bytes");
            let mut receipt: serde_json::Value =
                serde_json::from_slice(&receipt_bytes).expect("receipt JSON");
            match mutation {
                "receipt-did" => receipt["did"] = serde_json::json!("did:plc:wrong"),
                "receipt-key-identity" => {
                    receipt["keyIdentity"] = serde_json::json!("wrong-key-identity")
                }
                "receipt-did-key" => {
                    receipt["didKey"] = serde_json::json!(
                        "did:key:zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme"
                    )
                }
                "receipt-document-revision" => {
                    receipt["documentRevision"] = serde_json::json!("wrong-revision")
                }
                "receipt-document-cid" => {
                    receipt["documentCid"] = serde_json::json!(
                        "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    )
                }
                "receipt-account-revision" => {
                    receipt["accountObservationRevision"] = serde_json::json!(2)
                }
                "receipt-lifecycle-revision" => receipt["lifecycleRevision"] = serde_json::json!(2),
                _ => {}
            }
            copied
                .metadata_write()
                .put_kv(
                    crate::storage_ports::TABLE_DID_DOC_RECEIPTS,
                    did.as_str(),
                    &serde_json::to_vec(&receipt).expect("receipt encode"),
                )
                .expect("write mutated receipt");
        }
        drop(copied);
        assert!(build(copy.path()).is_err(), "mutation {mutation} must fail");
    }
}

#[test]
fn pending_plc_genesis_mutations_and_stage_resumes() {
    use crate::persistent_state::{PendingPlcGenesis, PlcGenesisStage};
    use crate::signing::{FileRepositoryKeyPort, RepositoryKeyPort};
    use neco_atproto_core::Handle;
    use neco_atproto_identity::plc::PlcOperationBuilder;
    use neco_atproto_identity::resolver::{ResolutionEnvironment, ResolvingIdentity};

    fn copy_dir(src: &std::path::Path, dst: &std::path::Path) {
        std::fs::create_dir_all(dst).expect("mkdir");
        for entry in std::fs::read_dir(src).expect("readdir") {
            let entry = entry.expect("entry");
            let target = dst.join(entry.file_name());
            if entry.file_type().expect("ft").is_dir() {
                copy_dir(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).expect("copy");
            }
        }
    }

    let directory = tempfile::tempdir().expect("data directory");
    let key_port =
        FileRepositoryKeyPort::open(directory.path().join("repository-keys")).expect("key port");
    let prepared = key_port.prepare_key().expect("prepared key");
    let handle = Handle::new("alice.test").expect("handle");
    let rotation = crate::api::PdsSigningKey::from_bytes([0x42; 32]).expect("rotation");
    let endpoint = "https://pds.test";
    let operation = PlcOperationBuilder::new()
        .rotation_key(rotation.did_key())
        .verification_method("atproto", prepared.public_key().did_key())
        .handle(&handle)
        .pds_endpoint(endpoint)
        .build_genesis()
        .expect("unsigned genesis")
        .sign_genesis(&rotation)
        .expect("signed genesis");
    let did = operation.genesis_did().expect("did").as_str().to_owned();
    let signature = operation
        .raw()
        .get("sig")
        .and_then(JsonValueExt::as_str)
        .expect("signature")
        .to_owned();
    let intent_id =
        crate::persistent_state::compute_plc_genesis_intent_id(&operation).expect("intent id");
    let password_hash = crate::api::pds_password_hash("correct horse battery staple".as_bytes());
    let pending = PendingPlcGenesis {
        did: did.clone(),
        handle: "alice.test".to_owned(),
        pds_endpoint: endpoint.to_owned(),
        rotation_did_key: rotation.did_key().to_owned(),
        preparation_identity: prepared.preparation_identity().to_owned(),
        repository_did_key: prepared.public_key().did_key().to_owned(),
        signature,
        stage: PlcGenesisStage::Prepared,
        bound_key_identity: None,
        email: None,
        password_hash,
        invite_code: None,
        intent_id,
    };
    let plc_directory = crate::builder::testing::FixturePlcDirectory::default();
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("server DID"))
        .jwt_secret([0x42; 32])
        .pds_endpoint(endpoint)
        .plc_signer(Arc::new(rotation))
        .repository_key_port(Arc::new(key_port))
        .identity_resolver(Arc::new(std::sync::Mutex::new(ResolvingIdentity::new(
            plc_directory.clone(),
            ResolutionEnvironment::Development,
        ))))
        .plc_directory(Arc::new(plc_directory.clone()))
        .data_dir(directory.path())
        .build_file()
        .expect("initial app");
    drop(app);
    {
        let store =
            crate::persistent_state::PersistentStateStore::open(directory.path()).expect("open");
        store
            .metadata_write()
            .put_kv(
                crate::storage_ports::TABLE_PENDING_PLC_GENESES,
                "alice.test",
                &serde_json::to_vec(&pending).expect("encode pending"),
            )
            .expect("seed pending");
    }

    let pending_intent_json = serde_json::to_value(&pending).expect("intent json");
    for mutation in [
        "did",
        "handle",
        "endpoint",
        "rotation-key",
        "repository-key",
        "preparation-identity",
        "signature",
        "stage-unknown",
        "stage-bound-missing",
        "stage-bound-extra",
        "stage-bound-wrong",
    ] {
        let copy = tempfile::tempdir().expect("mutation copy");
        copy_dir(directory.path(), copy.path());
        let mut intent = pending_intent_json.clone();
        match mutation {
            "did" => intent["did"] = serde_json::json!("did:plc:wrong"),
            "handle" => intent["handle"] = serde_json::json!("bob.test"),
            "endpoint" => intent["pds_endpoint"] = serde_json::json!("https://wrong.test"),
            "rotation-key" => {
                intent["rotation_did_key"] =
                    serde_json::json!(crate::api::PdsSigningKey::from_bytes([0x52; 32])
                        .expect("alternate rotation key")
                        .did_key())
            }
            "repository-key" => {
                let alt_port =
                    FileRepositoryKeyPort::open(copy.path().join("alt-keys")).expect("alt port");
                intent["repository_did_key"] = serde_json::json!(alt_port
                    .prepare_key()
                    .expect("alt key")
                    .public_key()
                    .did_key())
            }
            "preparation-identity" => {
                intent["preparation_identity"] = serde_json::json!("absent-prepared-key")
            }
            "signature" => intent["signature"] = serde_json::json!("AAAA"),
            "stage-unknown" => intent["stage"] = serde_json::json!("Unknown"),
            "stage-bound-missing" => {
                intent["stage"] = serde_json::json!("KeyBound");
                intent["bound_key_identity"] = serde_json::Value::Null;
            }
            "stage-bound-extra" => intent["bound_key_identity"] = serde_json::json!("unexpected"),
            "stage-bound-wrong" => {
                intent["stage"] = serde_json::json!("KeyBound");
                intent["bound_key_identity"] = serde_json::json!("wrong")
            }
            _ => unreachable!(),
        }
        let rejected_bytes = serde_json::to_vec(&intent).expect("mutated intent");
        {
            let store = crate::persistent_state::PersistentStateStore::open(copy.path())
                .expect("copy store");
            store
                .metadata_write()
                .put_kv(
                    crate::storage_ports::TABLE_PENDING_PLC_GENESES,
                    "alice.test",
                    &rejected_bytes,
                )
                .expect("write mutated intent");
        }
        let copied_key_port =
            FileRepositoryKeyPort::open(copy.path().join("repository-keys")).expect("copied port");
        let result = PdsBuilder::new(Did::new("did:web:localhost").expect("server DID"))
            .jwt_secret([0x42; 32])
            .pds_endpoint(endpoint)
            .plc_signer(Arc::new(
                crate::api::PdsSigningKey::from_bytes([0x42; 32]).expect("PLC key"),
            ))
            .repository_key_port(Arc::new(copied_key_port))
            .identity_resolver(Arc::new(std::sync::Mutex::new(ResolvingIdentity::new(
                plc_directory.clone(),
                ResolutionEnvironment::Development,
            ))))
            .plc_directory(Arc::new(plc_directory.clone()))
            .data_dir(copy.path())
            .build_file();
        assert!(
            result.is_err(),
            "pending intent mutation {mutation} must fail"
        );
        let after_store = crate::persistent_state::PersistentStateStore::open(copy.path())
            .expect("reopen copy store");
        assert_eq!(
            after_store
                .metadata()
                .get_kv(
                    crate::storage_ports::TABLE_PENDING_PLC_GENESES,
                    "alice.test"
                )
                .expect("read rejected intent")
                .expect("rejected intent present"),
            rejected_bytes,
            "pending intent mutation {mutation} must not rewrite state"
        );
    }

    for stage in ["Prepared", "Submitted", "Observed", "KeyBound"] {
        let copy = tempfile::tempdir().expect("stage copy");
        copy_dir(directory.path(), copy.path());
        let stage_plc = crate::builder::testing::FixturePlcDirectory::default();
        if matches!(stage, "Submitted" | "Observed" | "KeyBound") {
            use crate::plc_directory::PlcDirectoryPort;
            stage_plc
                .submit_operation(&Did::new(&did).expect("did"), &operation)
                .expect("seed submitted plc");
        }
        let mut intent = pending_intent_json.clone();
        intent["stage"] = serde_json::json!(stage);
        if stage == "KeyBound" {
            let key_id = crate::content_hash::sha256_hex(pending.repository_did_key.as_bytes())
                .expect("key hash");
            intent["bound_key_identity"] = serde_json::json!(key_id);
            let did_hash = crate::content_hash::sha256_hex(did.as_bytes()).expect("did hash");
            let prepared_path = copy
                .path()
                .join("repository-keys/prepared")
                .join(format!("{}.k256", pending.preparation_identity));
            let bound_path = copy
                .path()
                .join("repository-keys")
                .join(format!("{did_hash}.k256"));
            std::fs::hard_link(prepared_path, bound_path).expect("simulate bound key");
        }
        {
            let store = crate::persistent_state::PersistentStateStore::open(copy.path())
                .expect("stage copy store");
            store
                .metadata_write()
                .put_kv(
                    crate::storage_ports::TABLE_PENDING_PLC_GENESES,
                    "alice.test",
                    &serde_json::to_vec(&intent).expect("staged intent"),
                )
                .expect("write staged intent");
        }
        let staged_key_port =
            FileRepositoryKeyPort::open(copy.path().join("repository-keys")).expect("staged port");
        let staged_app = PdsBuilder::new(Did::new("did:web:localhost").expect("server DID"))
            .jwt_secret([0x42; 32])
            .pds_endpoint(endpoint)
            .plc_signer(Arc::new(
                crate::api::PdsSigningKey::from_bytes([0x42; 32]).expect("PLC key"),
            ))
            .repository_key_port(Arc::new(staged_key_port))
            .identity_resolver(Arc::new(std::sync::Mutex::new(ResolvingIdentity::new(
                stage_plc.clone(),
                ResolutionEnvironment::Development,
            ))))
            .plc_directory(Arc::new(stage_plc))
            .data_dir(copy.path())
            .build_file()
            .expect("staged app");
        let mut core = staged_app.state.lock().expect("state");
        assert!(
            core.store
                .all_pending_plc_geneses()
                .expect("pending geneses")
                .is_empty(),
            "stage {stage} must resume and clear pending genesis on startup"
        );
        let session = crate::operations::PdsOperations { pds: &mut *core }
            .execute(
                "com.atproto.server.createSession",
                JsonValue::Obj(vec![
                    ("identifier".into(), JsonValue::Str("alice.test".into())),
                    (
                        "password".into(),
                        JsonValue::Str("correct horse battery staple".into()),
                    ),
                ]),
            )
            .expect("session after startup recovery");
        assert_eq!(
            session.get("did").and_then(JsonValue::as_str),
            Some(did.as_str()),
            "stage {stage} must resume with pending DID"
        );
    }
}

#[test]
fn fabricated_gc_completion_journal_observations_are_rejected() {
    use neco_atproto_core::{Nsid, RecordKey};
    use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
    use neco_atproto_repo::mutation::{MutationBatch, RepoWrite};
    use neco_atproto_repo::record::RecordLocator;
    use neco_atproto_repo::CommitData;

    let directory = tempfile::tempdir().expect("source");
    let did = Did::new("did:plc:alice").expect("did");
    let app = PdsBuilder::new(Did::new("did:web:localhost").expect("server DID"))
        .jwt_secret([42u8; 32])
        .plc_signer(Arc::new(crate::builder::testing::test_plc_signer()))
        .data_dir(directory.path())
        .build_file_test_fixture()
        .expect("file PDS");
    {
        let mut core = app.state.lock().expect("state");
        authorize_test_repository(&mut core, &did);
        core.create_record(
            &did,
            "app.bsky.feed.post",
            Some("seed"),
            &test_post("seed"),
            neco_atproto_repo::commit_manager::ValidateMode::Disabled,
            None,
        )
        .expect("seed record");
    }
    let persistent = app.persistent_state().expect("persistent");
    let head = persistent
        .get_repo_head(did.as_str())
        .expect("head")
        .expect("head present");
    let event = persistent
        .all_events()
        .expect("events")
        .into_iter()
        .rfind(|e| e.kind() == "#commit")
        .expect("commit event");
    let retention = persistent
        .get_repository_retention(did.as_str())
        .expect("retention")
        .expect("retention present");
    let block_cids: std::collections::BTreeSet<String> =
        head.reachable_blocks.iter().cloned().collect();
    let _ = &retention;
    drop(app);

    let mut scratch = MemoryBlockStore::new();
    let (_, rec_cid) = neco_atproto_server_core::dag_cbor::encode_record(&test_post("next"))
        .expect("encode record");
    let rec_bytes = neco_atproto_server_core::dag_cbor::encode_record(&test_post("next"))
        .expect("encode record")
        .0;
    scratch
        .write_block(rec_cid.clone(), rec_bytes)
        .expect("write");
    let signer = crate::api::PdsSigningKey::from_bytes([0x33; 32]).expect("signer");
    let tid = neco_atproto_core::Tid::next(None, 2, 0).expect("tid");
    let pub_res = MutationBatch::new(
        vec![RepoWrite::create(
            RecordLocator::new(
                did.clone(),
                Nsid::new("app.bsky.feed.post").expect("nsid"),
                RecordKey::new("next").expect("rkey"),
            ),
            rec_cid,
            None,
        )],
        None,
    )
    .apply(&scratch, &signer, None, did.as_str(), &tid)
    .expect("apply")
    .into_publication();
    let _ = CommitData::decode(
        &pub_res
            .signed_commit()
            .signed_bytes()
            .expect("signed bytes"),
    )
    .expect("commit");
    let journal = crate::persistent_state::RepoTransactionJournal {
        identity: "tx-fabricated".to_owned(),
        did: did.as_str().to_owned(),
        old_head: None,
        new_head: head,
        block_cids,
        blob_cids: std::collections::BTreeSet::new(),
        retention_scope: crate::persistent_state::RetentionScope::FullClosure,
        notifications: std::collections::BTreeMap::new(),
        event,
        stage: crate::persistent_state::JournalStage::EventAppended,
    };
    let journal_json = serde_json::to_value(&journal).expect("serialize journal");
    for (pointer, replacement) in [
        ("/identity", serde_json::json!("different-transaction")),
        ("/stage", serde_json::json!("Prepared")),
        (
            "/new_head/revision",
            serde_json::json!("different-revision"),
        ),
        (
            "/event/subject_revision",
            serde_json::json!("different-event-revision"),
        ),
    ] {
        let case_dir = tempfile::tempdir().expect("case dir");
        for entry in std::fs::read_dir(directory.path()).expect("readdir") {
            let entry = entry.expect("entry");
            let dst = case_dir.path().join(entry.file_name());
            if entry.file_type().expect("ft").is_dir() {
                fn cp(s: &std::path::Path, d: &std::path::Path) {
                    std::fs::create_dir_all(d).expect("mkdir");
                    for e in std::fs::read_dir(s).expect("r") {
                        let e = e.expect("e");
                        let t = d.join(e.file_name());
                        if e.file_type().expect("ft").is_dir() {
                            cp(&e.path(), &t);
                        } else {
                            std::fs::copy(e.path(), t).expect("c");
                        }
                    }
                }
                cp(&entry.path(), &dst);
            } else {
                std::fs::copy(entry.path(), dst).expect("copy");
            }
        }
        let mut value = journal_json.clone();
        *value.pointer_mut(pointer).expect("pointer") = replacement;
        let mutated: crate::persistent_state::RepoTransactionJournal =
            serde_json::from_value(value).expect("mutated");
        {
            let store =
                crate::persistent_state::PersistentStateStore::open(case_dir.path()).expect("open");
            store
                .metadata_write()
                .put_kv(
                    crate::storage_ports::TABLE_JOURNALS,
                    crate::persistent_state::JOURNAL_KEY_REPO,
                    &serde_json::to_vec(&mutated).expect("encode"),
                )
                .expect("write mutated journal");
        }
        assert!(
            crate::store_adapter::PdsStoreAdapter::open(case_dir.path()).is_err(),
            "fabricated completion must fail: {pointer}"
        );
    }
}

#[test]
fn put_blob_and_write_block_cid_mismatch_preserve_operation_and_subject() {
    use crate::persistent_state::{
        PersistenceFailure, PersistentStateStore, StoredBlock, StoredBlockCodec,
    };

    let dir = tempfile::tempdir().expect("dir");
    let store = PersistentStateStore::open(dir.path()).expect("open");
    let cid_err = store
        .put_blob(
            "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            b"wrong",
        )
        .unwrap_err();
    assert!(matches!(cid_err, PersistenceFailure::CidMismatch { .. }));
    assert_eq!(cid_err.operation(), "put blob");
    assert_eq!(
        cid_err.subject(),
        "bafkreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );

    let bad_block_err = store
        .write_block(
            "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &StoredBlock {
                codec: StoredBlockCodec::DagCbor,
                bytes: b"bad".to_vec(),
            },
        )
        .unwrap_err();
    assert!(matches!(
        bad_block_err,
        PersistenceFailure::CidMismatch { .. }
    ));
    assert_eq!(bad_block_err.operation(), "validate block");
}

#[test]
fn counting_blockstore_tests_in_crate() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex};

    use neco_atproto_core::{Nsid, RecordKey};
    use neco_atproto_repo::blockstore::{BlockStore, BlockStoreError, MemoryBlockStore};
    use neco_atproto_repo::commit_sign::{CommitSignError, CommitSigner};
    use neco_atproto_repo::mutation::{MutationBatch, RepoWrite};
    use neco_atproto_repo::record::RecordLocator;
    use neco_atproto_repo::CommitData;

    use crate::persistent_state::{
        materialize_repository_head, DurableEvent, RepoHead, SharedBlockStore, StoredBlock,
        StoredBlockCodec,
    };
    use crate::storage_ports::{MemoryBlobStore, MemoryMetadataStore};
    use crate::store_adapter::PdsStoreAdapter;

    struct CountingBlockStore {
        inner: MemoryBlockStore,
        reads_by_cid: Arc<Mutex<BTreeMap<String, u64>>>,
    }

    impl BlockStore for CountingBlockStore {
        fn read_block(
            &self,
            cid: &neco_atproto_core::Cid,
        ) -> Result<Option<Vec<u8>>, BlockStoreError> {
            *self
                .reads_by_cid
                .lock()
                .expect("reads lock")
                .entry(cid.as_str().to_owned())
                .or_insert(0) += 1;
            self.inner.read_block(cid)
        }

        fn write_block(
            &mut self,
            cid: neco_atproto_core::Cid,
            data: Vec<u8>,
        ) -> Result<(), BlockStoreError> {
            self.inner.write_block(cid, data)
        }
    }

    struct LocalSigner;
    impl CommitSigner for LocalSigner {
        fn sign(
            &self,
            _unsigned: &neco_atproto_repo::VerifiedUnsignedCommit,
        ) -> Result<[u8; 64], CommitSignError> {
            Ok([1; 64])
        }
        fn sign_prehash(&self, _prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
            Ok([1; 64])
        }
    }

    fn make_commit(
        did: &str,
        rkey: &str,
        seq: u64,
        gen_id: &str,
    ) -> (RepoHead, BTreeMap<String, StoredBlock>, DurableEvent) {
        let mut store = MemoryBlockStore::new();
        let (bytes, record_cid) =
            neco_atproto_server_core::dag_cbor::encode_record(&test_post(rkey)).expect("record");
        store
            .write_block(record_cid.clone(), bytes)
            .expect("write record");
        let locator = RecordLocator::new(
            Did::new(did).expect("did"),
            Nsid::new("app.bsky.feed.post").expect("nsid"),
            RecordKey::new(rkey).expect("rkey"),
        );
        let tid = neco_atproto_core::Tid::next(None, seq, 0).expect("tid");
        let publication = MutationBatch::new(
            vec![RepoWrite::create(locator, record_cid.clone(), None)],
            None,
        )
        .apply(&store, &LocalSigner, None, did, &tid)
        .expect("apply")
        .into_publication();
        let commit = publication.signed_commit().clone();
        let commit_cid = publication.signed_commit_cid().clone();
        for (cid, bytes) in publication.staged_blocks() {
            store
                .write_block(cid.clone(), bytes.clone())
                .expect("stage");
        }
        let (head, blocks) = materialize_repository_head(&store, &commit_cid).expect("head");
        let payload = neco_atproto_repo::build_diff_car(&store, None, &commit_cid).expect("car");
        let payload_cid = crate::content_hash::cid_multibase(neco_cid::Codec::Raw, &payload)
            .expect("payload cid");
        let ns = neco_atproto_sync::PdsEventNamespace::new(
            "did:web:pds.example".to_owned(),
            "https://pds.example".to_owned(),
            "com.atproto.sync.subscribeRepos".to_owned(),
        )
        .expect("ns");
        let prov = neco_atproto_sync::PdsEventProvenance::new(
            gen_id.to_owned(),
            seq,
            payload_cid,
            "#commit".to_owned(),
            commit.rev().as_str().to_owned(),
        )
        .expect("prov");
        let identity = neco_atproto_sync::PdsEventIdentity::new(ns.clone(), prov);
        let generation = neco_atproto_sync::PdsSourceGeneration::new(
            "source-1".to_owned(),
            gen_id.to_owned(),
            "obs-1".to_owned(),
            1,
        )
        .expect("gen");
        let cursor = neco_atproto_sync::PdsEventCursor::new(ns, gen_id.to_owned(), seq).expect("c");
        let scope = neco_atproto_sync::PdsEventAuthScope::PublicSync {
            capability_identity: "public-sync-v1".to_owned(),
            declaration_revision: 1,
        };
        let cov = neco_atproto_sync::PdsEventCoverage::new(
            "source-1".to_owned(),
            gen_id.to_owned(),
            vec![did.to_owned()],
            vec!["#commit".to_owned()],
            scope.clone(),
            100,
            seq,
        )
        .expect("cov");
        let (receipt, witness) = neco_atproto_sync::verify_repository_event(
            &store,
            &identity,
            &commit_cid,
            None,
            &payload,
        )
        .expect("verify");
        let event = DurableEvent::new(
            identity,
            generation,
            cursor,
            "2026-10-15T10:00:00Z".to_owned(),
            "#commit".to_owned(),
            commit.rev().as_str().to_owned(),
            payload,
            vec![neco_atproto_repo::RepoOp::Create {
                path: format!("app.bsky.feed.post/{rkey}"),
                cid: record_cid,
            }],
            receipt,
            witness,
            cov,
            scope,
            "public-sync-v1".to_owned(),
        )
        .expect("event");
        (head, blocks, event)
    }

    let reads = Arc::new(Mutex::new(BTreeMap::<String, u64>::new()));
    let counting = CountingBlockStore {
        inner: MemoryBlockStore::new(),
        reads_by_cid: Arc::clone(&reads),
    };
    let repo_store = PdsStoreAdapter::from_parts(
        Arc::new(MemoryMetadataStore::new()),
        Arc::new(MemoryBlobStore::new()),
        SharedBlockStore::new(counting),
    )
    .expect("from_parts");
    let gen_id = repo_store
        .metadata_store()
        .expect("meta")
        .event_generation_identity()
        .expect("gen id");

    let (untouched_head, untouched_blocks, untouched_event) =
        make_commit("did:plc:untouched", "r1", 1, &gen_id);
    let untouched_cids: BTreeSet<String> = untouched_blocks.keys().cloned().collect();
    repo_store
        .repository()
        .publish(
            "did:plc:untouched".to_owned(),
            None,
            untouched_head,
            untouched_blocks,
            BTreeMap::new(),
            BTreeMap::new(),
            untouched_event,
        )
        .expect("publish untouched");

    let (active_head, active_blocks, active_event) =
        make_commit("did:plc:active", "r2", 2, &gen_id);
    reads.lock().expect("reads lock").clear();
    repo_store
        .repository()
        .publish(
            "did:plc:active".to_owned(),
            None,
            active_head,
            active_blocks,
            BTreeMap::new(),
            BTreeMap::new(),
            active_event,
        )
        .expect("publish active");

    let observed = reads.lock().expect("reads lock");
    for cid in &untouched_cids {
        assert_eq!(
            observed.get(cid).copied().unwrap_or(0),
            0,
            "untouched repo block {cid} must not be read"
        );
    }
    drop(observed);

    let mut staging = MemoryBlockStore::new();
    let did = "did:plc:multicommit";
    let mut writes1 = Vec::new();
    let mut record1_cids = Vec::new();
    let mut ops1 = Vec::new();
    for i in 0..20usize {
        let (bytes, cid) =
            neco_atproto_server_core::dag_cbor::encode_record(&test_post(&format!("p-{i:02}")))
                .expect("record");
        staging.write_block(cid.clone(), bytes).expect("stage");
        record1_cids.push(cid.as_str().to_owned());
        ops1.push(neco_atproto_repo::RepoOp::Create {
            path: format!("app.bsky.feed.post/rec{i:02}"),
            cid: cid.clone(),
        });
        writes1.push(RepoWrite::create(
            RecordLocator::new(
                Did::new(did).expect("did"),
                Nsid::new("app.bsky.feed.post").expect("nsid"),
                RecordKey::new(format!("rec{i:02}")).expect("rkey"),
            ),
            cid,
            None,
        ));
    }
    let tid1 = neco_atproto_core::Tid::next(None, 1, 0).expect("tid1");
    let pub1 = MutationBatch::new(writes1, None)
        .apply(&staging, &LocalSigner, None, did, &tid1)
        .expect("apply 1")
        .into_publication();
    let c1 = pub1.signed_commit().clone();
    let c1_cid = pub1.signed_commit_cid().clone();
    for (cid, bytes) in pub1.staged_blocks() {
        staging
            .write_block(cid.clone(), bytes.clone())
            .expect("stage 1");
    }
    let (h1, b1) = materialize_repository_head(&staging, &c1_cid).expect("h1");
    let payload1 = neco_atproto_repo::build_diff_car(&staging, None, &c1_cid).expect("car1");
    let p1_cid =
        crate::content_hash::cid_multibase(neco_cid::Codec::Raw, &payload1).expect("p1 cid");
    let ns = neco_atproto_sync::PdsEventNamespace::new(
        "did:web:pds.example".to_owned(),
        "https://pds.example".to_owned(),
        "com.atproto.sync.subscribeRepos".to_owned(),
    )
    .expect("ns");
    let prov1 = neco_atproto_sync::PdsEventProvenance::new(
        gen_id.clone(),
        3,
        p1_cid,
        "#commit".to_owned(),
        c1.rev().as_str().to_owned(),
    )
    .expect("prov1");
    let id1 = neco_atproto_sync::PdsEventIdentity::new(ns.clone(), prov1);
    let gen1 = neco_atproto_sync::PdsSourceGeneration::new(
        "source-1".to_owned(),
        gen_id.clone(),
        "obs-1".to_owned(),
        1,
    )
    .expect("gen1");
    let cur1 = neco_atproto_sync::PdsEventCursor::new(ns.clone(), gen_id.clone(), 3).expect("cur1");
    let scope = neco_atproto_sync::PdsEventAuthScope::PublicSync {
        capability_identity: "public-sync-v1".to_owned(),
        declaration_revision: 1,
    };
    let cov1 = neco_atproto_sync::PdsEventCoverage::new(
        "source-1".to_owned(),
        gen_id.clone(),
        vec![did.to_owned()],
        vec!["#commit".to_owned()],
        scope.clone(),
        100,
        3,
    )
    .expect("cov1");
    let (r1, w1) =
        neco_atproto_sync::verify_repository_event(&staging, &id1, &c1_cid, None, &payload1)
            .expect("verify1");
    let ev1 = DurableEvent::new(
        id1,
        gen1.clone(),
        cur1,
        "2026-10-15T10:00:00Z".to_owned(),
        "#commit".to_owned(),
        c1.rev().as_str().to_owned(),
        payload1,
        ops1,
        r1,
        w1,
        cov1,
        scope.clone(),
        "public-sync-v1".to_owned(),
    )
    .expect("ev1");
    repo_store
        .repository()
        .publish(
            did.to_owned(),
            None,
            h1,
            b1,
            BTreeMap::new(),
            BTreeMap::new(),
            ev1,
        )
        .expect("publish 1");

    let (r2_bytes, r2_cid) =
        neco_atproto_server_core::dag_cbor::encode_record(&test_post("p-99")).expect("record 2");
    staging
        .write_block(r2_cid.clone(), r2_bytes.clone())
        .expect("stage 2");
    let tid2 = neco_atproto_core::Tid::next(Some(&tid1), 2, 0).expect("tid2");
    let pub2 = MutationBatch::new(
        vec![RepoWrite::create(
            RecordLocator::new(
                Did::new(did).expect("did"),
                Nsid::new("app.bsky.feed.post").expect("nsid"),
                RecordKey::new("rec99").expect("rkey"),
            ),
            r2_cid.clone(),
            None,
        )],
        None,
    )
    .apply(&staging, &LocalSigner, Some((&c1_cid, &c1)), did, &tid2)
    .expect("apply 2")
    .into_publication();
    let c2 = pub2.signed_commit().clone();
    let c2_cid = pub2.signed_commit_cid().clone();
    let mut delta_blocks = BTreeMap::new();
    delta_blocks.insert(
        r2_cid.as_str().to_owned(),
        StoredBlock {
            codec: StoredBlockCodec::DagCbor,
            bytes: r2_bytes,
        },
    );
    for (cid, bytes) in pub2.staged_blocks() {
        staging
            .write_block(cid.clone(), bytes.clone())
            .expect("stage c2");
        delta_blocks.insert(
            cid.as_str().to_owned(),
            StoredBlock {
                codec: StoredBlockCodec::DagCbor,
                bytes: bytes.clone(),
            },
        );
    }
    let h2 = RepoHead {
        did: did.to_owned(),
        revision: c2.rev().as_str().to_owned(),
        commit_cid: c2_cid.as_str().to_owned(),
        reachable_blocks: Vec::new(),
    };
    let payload2 =
        neco_atproto_repo::build_diff_car(&staging, Some(&c1_cid), &c2_cid).expect("car2");
    let p2_cid =
        crate::content_hash::cid_multibase(neco_cid::Codec::Raw, &payload2).expect("p2 cid");
    let prov2 = neco_atproto_sync::PdsEventProvenance::new(
        gen_id.clone(),
        4,
        p2_cid,
        "#commit".to_owned(),
        c2.rev().as_str().to_owned(),
    )
    .expect("prov2");
    let id2 = neco_atproto_sync::PdsEventIdentity::new(ns.clone(), prov2);
    let cur2 = neco_atproto_sync::PdsEventCursor::new(ns, gen_id.clone(), 4).expect("cur2");
    let scope = neco_atproto_sync::PdsEventAuthScope::PublicSync {
        capability_identity: "public-sync-v1".to_owned(),
        declaration_revision: 1,
    };
    let cov2 = neco_atproto_sync::PdsEventCoverage::new(
        "source-1".to_owned(),
        gen_id,
        vec![did.to_owned()],
        vec!["#commit".to_owned()],
        scope.clone(),
        100,
        4,
    )
    .expect("cov2");
    let (r2, w2) = neco_atproto_sync::verify_repository_event(
        &staging,
        &id2,
        &c2_cid,
        Some(&c1_cid),
        &payload2,
    )
    .expect("verify2");
    let ev2 = DurableEvent::new(
        id2,
        gen1,
        cur2,
        "2026-10-15T10:00:00Z".to_owned(),
        "#commit".to_owned(),
        c2.rev().as_str().to_owned(),
        payload2,
        vec![neco_atproto_repo::RepoOp::Create {
            path: "app.bsky.feed.post/rec99".to_owned(),
            cid: r2_cid,
        }],
        r2,
        w2,
        cov2,
        scope,
        "public-sync-v1".to_owned(),
    )
    .expect("ev2");
    reads.lock().expect("reads lock").clear();
    repo_store
        .repository()
        .publish_delta(
            did.to_owned(),
            Some(c1_cid.as_str().to_owned()),
            h2,
            delta_blocks,
            BTreeMap::new(),
            BTreeMap::new(),
            ev2,
        )
        .expect("publish 2");
    let observed = reads.lock().expect("reads lock");
    for cid in &record1_cids {
        assert_eq!(
            observed.get(cid).copied().unwrap_or(0),
            0,
            "unchanged record block {cid} from commit 1 must not be read"
        );
    }
    let _ = CommitData::decode;
}
