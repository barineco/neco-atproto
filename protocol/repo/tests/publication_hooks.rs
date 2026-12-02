use neco_atproto_core::{Cid, Nsid, RecordKey, Tid};
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::commit_manager::{
    CommitEvent, CommitHook, CompositeCommitHook, HookFailure,
};
use neco_atproto_repo::record::RecordLocator;
use neco_atproto_repo::{CommitManager, RecordCas, RepoWrite, SecpCommitSigner, ValidateMode};
use neco_cbor::{encode_dag, CborValue};
use neco_cid::{Base, Codec};
use std::sync::{Arc, Mutex};
struct Hook {
    identity: &'static str,
    fail: bool,
    order: Arc<Mutex<Vec<&'static str>>>,
}
impl CommitHook for Hook {
    fn identity(&self) -> &str {
        self.identity
    }
    fn on_commit(
        &mut self,
        repo: &str,
        event: &CommitEvent,
        _store: &dyn BlockStore,
    ) -> Result<(), HookFailure> {
        self.order.lock().unwrap().push(self.identity);
        if self.fail {
            Err(HookFailure::new(
                "index update",
                repo,
                &event.commit_cid,
                Some("app.bsky.feed.post/a"),
                std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected store failure",
                ),
            ))
        } else {
            Ok(())
        }
    }
}
#[test]
fn publication_retains_sealed_head_ordered_hook_identities_and_original_typed_cause() {
    let bytes = encode_dag(&CborValue::Map(vec![(
        CborValue::Text("$type".into()),
        CborValue::Text("app.bsky.feed.post".into()),
    )]))
    .unwrap();
    let cid = Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, &bytes)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    let locator = RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice123").unwrap(),
        Nsid::new("app.bsky.feed.post").unwrap(),
        RecordKey::new("a").unwrap(),
    );
    let signer = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([7; 32]).unwrap());
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);
    let candidate = manager
        .apply_batch_with_record_blocks(
            vec![RepoWrite::put(locator, cid, RecordCas::Absent, None)],
            None,
            ValidateMode::Disabled,
            None,
            &signer,
            &[(
                Cid::new(
                    neco_cid::Cid::compute(Codec::DagCbor, &bytes)
                        .expect("CID")
                        .to_multibase(Base::Base32Lower),
                )
                .unwrap(),
                bytes,
            )],
            &Tid::next(None, 1, 0).unwrap(),
        )
        .unwrap();
    let order = Arc::new(Mutex::new(Vec::new()));
    let mut hooks = CompositeCommitHook::new();
    for (identity, fail) in [("first", false), ("index", true), ("third", false)] {
        hooks.push(Box::new(Hook {
            identity,
            fail,
            order: order.clone(),
        }));
    }
    let outcome = manager.publish(candidate, Some(&mut hooks)).unwrap();
    assert_eq!(manager.head().unwrap().0, outcome.sealed().cid());
    assert_eq!(outcome.event().commit_cid, *outcome.sealed().cid());
    assert_eq!(*order.lock().unwrap(), vec!["first", "index", "third"]);
    assert_eq!(
        outcome
            .hooks()
            .iter()
            .map(|hook| hook.identity())
            .collect::<Vec<_>>(),
        vec!["first", "index", "third"]
    );
    assert!(outcome.hooks()[0].result().is_ok());
    assert!(outcome.hooks()[2].result().is_ok());
    let failure = outcome.hooks()[1].result().unwrap_err();
    assert_eq!(failure.operation(), "index update");
    assert_eq!(failure.repo(), manager.did());
    assert_eq!(failure.commit_cid(), outcome.sealed().cid());
    assert_eq!(failure.path(), Some("app.bsky.feed.post/a"));
    assert_eq!(
        failure
            .cause()
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
}
