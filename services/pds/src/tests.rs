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
    if !state.accounts.contains_key(repo.as_str()) {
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
        let repository_store = state.repository_store.clone().expect("repository store");
        let mut persistent = repository_store.persistent().expect("persistent state");
        let mut next = persistent.state().clone();
        next.signing_key_references
            .insert(repo.as_str().to_owned(), "stale-key".to_owned());
        persistent.replace(next).expect("replace state");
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
        let before = state
            .repository_store
            .as_ref()
            .expect("repository store")
            .persistent()
            .expect("persistent")
            .state()
            .clone();
        expected_event_count = before.events.len() + 1;
        crate::account::transition_persistent_account(
            &mut state,
            &did,
            crate::account::AccountTransitionAction::Deactivate { delete_after: None },
            "account-transition-test",
            "2026-07-17T00:00:00Z",
        )
        .expect("deactivate");
        let persistent = state
            .repository_store
            .as_ref()
            .expect("repository store")
            .persistent()
            .expect("persistent");
        assert_eq!(persistent.state().events.len(), before.events.len() + 1);
        assert!(persistent.state().account_journal.is_none());
        drop(persistent);
        crate::account::transition_persistent_account(
            &mut state,
            &did,
            crate::account::AccountTransitionAction::Deactivate { delete_after: None },
            "account-transition-test",
            "2026-07-17T00:00:00Z",
        )
        .expect("idempotent retry");
        assert!(crate::account::transition_persistent_account(
            &mut state,
            &did,
            crate::account::AccountTransitionAction::Deactivate { delete_after: None },
            "different-actor",
            "2026-07-17T00:00:00Z",
        )
        .is_err());
        assert!(crate::account::transition_persistent_account(
            &mut state,
            &did,
            crate::account::AccountTransitionAction::Deactivate { delete_after: None },
            "account-transition-test",
            "2026-07-17T00:00:01Z",
        )
        .is_err());
        assert_eq!(
            state
                .repository_store
                .as_ref()
                .expect("repository store")
                .persistent()
                .expect("persistent")
                .state()
                .events
                .len(),
            before.events.len() + 1
        );
        let after = state
            .repository_store
            .as_ref()
            .expect("repository store")
            .persistent()
            .expect("persistent")
            .state()
            .clone();
        let event = after.events.last().expect("account event").clone();
        let before_account: serde_json::Value =
            serde_json::from_slice(before.accounts.get(did.as_str()).expect("before account"))
                .expect("before account json");
        let before_availability: crate::account::AccountAvailability = serde_json::from_value(
            before_account
                .get("availability")
                .cloned()
                .expect("before availability"),
        )
        .expect("before availability decode");
        let transition_receipt = crate::account::reduce_account_transition(
            &before_availability,
            crate::account::AccountTransitionAction::Deactivate { delete_after: None },
            "account-transition-test",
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
        let account_bytes = after.accounts.get(did.as_str()).expect("account").clone();
        let authority_receipt = after
            .did_document_receipts
            .get(did.as_str())
            .expect("authority receipt")
            .clone();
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
            let mut crash_state = if matches!(
                stage,
                crate::persistent_state::AccountJournalStage::Prepared
            ) {
                before.clone()
            } else {
                after.clone()
            };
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
            crash_state.account_journal = Some(journal);
            crate::persistent_state::PersistentStateStore::open(recovery_directory.path())
                .expect("recovery store")
                .replace(crash_state)
                .expect("crash state");
            let recovered =
                crate::persistent_state::PersistentStateStore::open(recovery_directory.path())
                    .expect("recover account transition");
            assert_eq!(
                recovered.state().accounts.get(did.as_str()),
                Some(&account_bytes)
            );
            assert_eq!(recovered.state().events.len(), before.events.len() + 1);
            assert!(recovered.state().account_journal.is_none());
        }
    }
    drop(app);
    let reopened = crate::persistent_state::PersistentStateStore::open(directory.path())
        .expect("reopen persistent state");
    assert_eq!(reopened.state().events.len(), expected_event_count);
    assert!(reopened.state().account_journal.is_none());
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
    {
        let repository_store = state.repository_store.as_ref().expect("repository store");
        let mut persistent = repository_store.persistent().expect("persistent");
        let mut next = persistent.state().clone();
        next.account_deletion_tokens.insert(
            did.as_str().to_owned(),
            crate::account::EmailTokenRecord {
                consumed: false,
                did: did.as_str().to_owned(),
                token_identity: token_identity.clone(),
                issued_at: 1,
                expires_at: u64::MAX,
                request_revision: 1,
            },
        );
        persistent.replace(next).expect("deletion token");
    }
    let before = state
        .repository_store
        .as_ref()
        .expect("repository store")
        .persistent()
        .expect("persistent")
        .state()
        .clone();
    let previous: crate::account::AccountAvailability = serde_json::from_value(
        serde_json::from_slice::<serde_json::Value>(
            before.accounts.get(did.as_str()).expect("account"),
        )
        .expect("account json")
        .get("availability")
        .cloned()
        .expect("availability"),
    )
    .expect("availability decode");
    let action = crate::account::AccountTransitionAction::Delete {
        deletion_token_identity: token_identity.clone(),
    };
    let actor = session_store_key(&access).expect("session key");
    let transition = crate::account::reduce_account_transition(
        &previous,
        action.clone(),
        &actor,
        "2026-07-17T00:00:00Z",
    )
    .expect("delete transition");
    crate::account::transition_persistent_account(
        &mut state,
        &did,
        action,
        &actor,
        "2026-07-17T00:00:00Z",
    )
    .expect("delete account");
    let after = state
        .repository_store
        .as_ref()
        .expect("repository store")
        .persistent()
        .expect("persistent")
        .state()
        .clone();
    let deletion_session_keys = [
        session_store_key(&access).expect("session key"),
        session_store_key(&refresh).expect("session key"),
    ];
    let revoked_sessions = deletion_session_keys
        .iter()
        .map(|key| {
            (
                key.clone(),
                before.sessions.get(key).expect("session bytes").clone(),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let valid_delete_journal = crate::persistent_state::AccountTransitionJournal::new(
        transition.clone(),
        did.as_str().to_owned(),
        after.accounts.get(did.as_str()).expect("account").clone(),
        after
            .did_document_receipts
            .get(did.as_str())
            .expect("authority receipt")
            .clone(),
        vec![after.events.last().expect("account event").clone()],
        revoked_sessions.clone(),
    )
    .expect("delete journal");
    crate::persistent_state::AccountTransitionJournal::new(
        transition.clone(),
        did.as_str().to_owned(),
        after.accounts.get(did.as_str()).expect("account").clone(),
        after
            .did_document_receipts
            .get(did.as_str())
            .expect("authority receipt")
            .clone(),
        vec![after.events.last().expect("account event").clone()],
        std::collections::BTreeMap::new(),
    )
    .expect("delete journal with an empty session inventory");
    let first_key = deletion_session_keys.first().expect("session key");
    for mutation in ["missing", "added", "other-did"] {
        let mut value = serde_json::to_value(&valid_delete_journal).expect("journal value");
        let inventory = value
            .pointer_mut("/receipt/publication/revoked_sessions")
            .and_then(serde_json::Value::as_object_mut)
            .expect("session inventory");
        match mutation {
            "missing" => {
                inventory.remove(first_key);
            }
            "added" => {
                inventory.insert(
                    "unlisted-session-key".to_owned(),
                    serde_json::to_value(
                        revoked_sessions
                            .get(first_key)
                            .expect("existing session bytes"),
                    )
                    .expect("session bytes value"),
                );
            }
            "other-did" => {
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
            }
            _ => unreachable!(),
        }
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
        let mut mutation_state = before.clone();
        mutation_state.account_journal = Some(mutation_journal);
        let mutation_directory = tempfile::tempdir().expect("mutation directory");
        assert!(
            crate::persistent_state::PersistentStateStore::open(mutation_directory.path())
                .expect("mutation store")
                .replace(mutation_state)
                .is_err(),
            "session inventory mutation must fail: {mutation}"
        );
    }
    let mut completed_with_session = after.clone();
    completed_with_session.sessions.insert(
        first_key.clone(),
        revoked_sessions
            .get(first_key)
            .expect("existing session bytes")
            .clone(),
    );
    let completed_directory = tempfile::tempdir().expect("completed directory");
    assert!(
        crate::persistent_state::PersistentStateStore::open(completed_directory.path())
            .expect("completed store")
            .replace(completed_with_session)
            .is_err()
    );
    assert!(deletion_session_keys
        .iter()
        .all(|key| before.sessions.contains_key(key) && !after.sessions.contains_key(key)));
    assert!(!after.account_deletion_tokens.contains_key(did.as_str()));
    for stage in [
        crate::persistent_state::AccountJournalStage::Prepared,
        crate::persistent_state::AccountJournalStage::Published,
    ] {
        let recovery_directory = tempfile::tempdir().expect("recovery directory");
        let mut crash_state = if stage == crate::persistent_state::AccountJournalStage::Prepared {
            before.clone()
        } else {
            after.clone()
        };
        let mut journal = valid_delete_journal.clone();
        journal.set_stage(stage);
        crash_state.account_journal = Some(journal);
        crate::persistent_state::PersistentStateStore::open(recovery_directory.path())
            .expect("recovery store")
            .replace(crash_state)
            .expect("crash state");
        let recovered =
            crate::persistent_state::PersistentStateStore::open(recovery_directory.path())
                .expect("recover deletion");
        assert!(deletion_session_keys
            .iter()
            .all(|key| !recovered.state().sessions.contains_key(key)));
        assert!(!recovered
            .state()
            .account_deletion_tokens
            .contains_key(did.as_str()));
        assert!(recovered.state().account_journal.is_none());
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
            crate::account::AccountTransitionAction::Deactivate { delete_after: None },
            "activation-receipt-test",
            "2026-07-17T00:00:00Z",
        )
        .expect("deactivate");
    }
    let action_receipt = app
        .activate_account(&did, "activation-receipt-test", "2026-07-17T00:00:01Z")
        .expect("activate through production administration port");
    assert_eq!(action_receipt.did(), did.as_str());
    assert!(!action_receipt.transition_request_identity().is_empty());
    assert!(!action_receipt.identity().is_empty());
    let state = app.state.lock().expect("state lock");
    let mut persistent = state
        .repository_store
        .as_ref()
        .expect("repository store")
        .persistent()
        .expect("persistent");
    let receipt = persistent
        .state()
        .activation_event_receipts
        .get(action_receipt.transition_request_identity())
        .cloned()
        .expect("activation receipt");
    assert_eq!(receipt, action_receipt);
    assert_eq!(
        persistent
            .state()
            .events
            .iter()
            .rev()
            .take(3)
            .map(|event| event.kind())
            .collect::<Vec<_>>(),
        vec!["#commit", "#account", "#identity"]
    );
    assert_eq!(persistent.state().activation_event_receipts.len(), 1);
    let mut mutated = serde_json::to_value(persistent.state()).expect("persistent state value");
    let receipt = mutated["activation_event_receipts"]
        .as_object_mut()
        .expect("activation receipts")
        .values_mut()
        .next()
        .expect("activation receipt");
    receipt["commit_cid"] = serde_json::json!("bafyreidifferent");
    let mutated: crate::persistent_state::PdsPersistentState =
        serde_json::from_value(mutated).expect("mutated state");
    assert!(persistent.replace(mutated).is_err());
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
        let event_count = state
            .repository_store
            .as_ref()
            .expect("repository store")
            .persistent()
            .expect("persistent")
            .state()
            .events
            .len();
        event_count
    };
    app.administer_account(
        &did,
        crate::account::AccountAdministrationCommand::Suspend,
        "moderation-capability",
        "2026-07-17T00:00:00Z",
    )
    .expect("suspend account");
    app.administer_account(
        &did,
        crate::account::AccountAdministrationCommand::Observe {
            active: false,
            status: Some("future-moderation-state".to_owned()),
        },
        "external-observation-capability",
        "2026-07-17T00:00:01Z",
    )
    .expect("observe account");
    let state = app.state.lock().expect("state lock");
    let durable = state
        .repository_store
        .as_ref()
        .expect("repository store")
        .persistent()
        .expect("persistent");
    assert_eq!(durable.state().events.len(), event_count + 2);
    assert_eq!(durable.state().account_transition_receipts.len(), 2);
    let account: serde_json::Value =
        serde_json::from_slice(durable.state().accounts.get(did.as_str()).expect("account"))
            .expect("account json");
    let availability: crate::account::AccountAvailability =
        serde_json::from_value(account.get("availability").cloned().expect("availability"))
            .expect("availability decode");
    assert_eq!(
        availability
            .status()
            .map(crate::account::PreservedAccountStatus::as_wire),
        Some("future-moderation-state")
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
    assert!(state.accounts.contains_key("did:plc:alice"));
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
        directory.path().join("repository-blocks").join(commit_cid),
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

#[cfg(unix)]
#[test]
fn durable_publish_permission_failure_rolls_back_same_process_repository() {
    use std::os::unix::fs::PermissionsExt;

    if !readonly_directory_denies_writes() {
        return;
    }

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

    let failed = {
        let _guard = DirectoryPermissionGuard {
            path: directory.path().to_path_buf(),
            restore: std::fs::Permissions::from_mode(0o700),
        };
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o500))
            .expect("deny writes");
        state.create_record(
            &repo,
            "app.bsky.feed.post",
            Some("denied"),
            &test_post("denied"),
            neco_atproto_repo::commit_manager::ValidateMode::Disabled,
            None,
        )
    };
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
