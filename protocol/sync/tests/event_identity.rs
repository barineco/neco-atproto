use neco_atproto_core::{Cid, Nsid, RecordKey};
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::commit_sign::{CommitSignError, CommitSigner};
use neco_atproto_repo::mst::MstNodeDecoder;
use neco_atproto_repo::mutation::{MutationBatch, RepoWrite};
use neco_atproto_repo::record::RecordLocator;
use neco_atproto_sync::{
    encode_identity_event, verify_identity_event, verify_repository_event, DurableEventProof,
    DurableEventReceipt, DurableIdentityEventReceipt, PdsDeliveryWitness, PdsEventAuthScope,
    PdsEventCoverage, PdsEventCursor, PdsEventFailure, PdsEventIdentity, PdsEventNamespace,
    PdsEventProvenance, PdsEventWitness, PdsSubscriptionWitness,
};

struct FixtureSigner;

impl CommitSigner for FixtureSigner {
    fn sign(
        &self,
        _unsigned_commit: &neco_atproto_repo::VerifiedUnsignedCommit,
    ) -> Result<[u8; 64], CommitSignError> {
        Ok([1; 64])
    }

    fn sign_prehash(&self, _prehash: [u8; 32]) -> Result<[u8; 64], CommitSignError> {
        Ok([1; 64])
    }
}

struct RepositoryFixture {
    store: MemoryBlockStore,
    commit_cid: Cid,
    car: Vec<u8>,
    event: PdsEventIdentity,
    receipt: DurableEventReceipt,
    witness: PdsEventWitness,
}

fn repository_fixture() -> RepositoryFixture {
    let mut store = MemoryBlockStore::new();
    let record = neco_cbor::encode_dag(&neco_cbor::CborValue::Map(vec![
        (
            neco_cbor::CborValue::Text("text".to_owned()),
            neco_cbor::CborValue::Text("fixture".to_owned()),
        ),
        (
            neco_cbor::CborValue::Text("$type".to_owned()),
            neco_cbor::CborValue::Text("app.bsky.feed.post".to_owned()),
        ),
    ]))
    .expect("record");
    let record_cid = Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &record)
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .expect("record CID");
    store
        .write_block(record_cid.clone(), record)
        .expect("write record");
    let locator = RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice").expect("identifier"),
        Nsid::new("app.bsky.feed.post").expect("collection"),
        RecordKey::new("fixture").expect("rkey"),
    );
    let prepared = MutationBatch::new(vec![RepoWrite::create(locator, record_cid, None)], None)
        .apply(
            &store,
            &FixtureSigner,
            None,
            "did:plc:alice",
            &neco_atproto_core::Tid::next(None, 1, 0).expect("revision"),
        )
        .expect("commit");
    let publication = prepared.into_publication();
    let commit = publication.signed_commit().clone();
    let commit_cid = publication.signed_commit_cid().clone();
    for (cid, bytes) in publication.staged_blocks() {
        store
            .write_block(cid.clone(), bytes.clone())
            .expect("publish block");
    }
    let car = neco_atproto_repo::build_diff_car(&store, None, &commit_cid).expect("CAR");
    let payload_cid = neco_cid::Cid::compute(neco_cid::Codec::Raw, &car)
        .expect("CID")
        .to_multibase(neco_cid::Base::Base32Lower);
    let namespace = PdsEventNamespace::new(
        "did:web:pds.example".to_owned(),
        "https://pds.example".to_owned(),
        "com.atproto.sync.subscribeRepos".to_owned(),
    )
    .expect("namespace");
    let provenance = PdsEventProvenance::new(
        "generation-1".to_owned(),
        42,
        payload_cid,
        "#commit".to_owned(),
        commit.rev().as_str().to_owned(),
    )
    .expect("provenance");
    let event = PdsEventIdentity::new(namespace, provenance);
    let (receipt, witness) =
        verify_repository_event(&store, &event, &commit_cid, None, &car).expect("verify");
    RepositoryFixture {
        store,
        commit_cid,
        car,
        event,
        receipt,
        witness,
    }
}

fn mutated_event(original: &PdsEventIdentity, index: usize) -> PdsEventIdentity {
    let namespace_values = [
        if index == 0 {
            "did:web:other"
        } else {
            original.namespace().service_did()
        },
        if index == 1 {
            "https://other.example"
        } else {
            original.namespace().endpoint()
        },
        if index == 2 {
            "other.subscription"
        } else {
            original.namespace().subscription_nsid()
        },
    ];
    let namespace = PdsEventNamespace::new(
        namespace_values[0].to_owned(),
        namespace_values[1].to_owned(),
        namespace_values[2].to_owned(),
    )
    .expect("namespace");
    let provenance = PdsEventProvenance::new(
        if index == 3 {
            "generation-2".to_owned()
        } else {
            original
                .provenance()
                .source_generation_identity()
                .to_owned()
        },
        if index == 4 {
            43
        } else {
            original.provenance().source_cursor()
        },
        if index == 5 {
            "other-payload".to_owned()
        } else {
            original.provenance().payload_cid().to_owned()
        },
        if index == 6 {
            "#identity".to_owned()
        } else {
            original.provenance().event_kind().to_owned()
        },
        if index == 7 {
            "different-revision".to_owned()
        } else {
            original.provenance().subject_revision().to_owned()
        },
    )
    .expect("provenance");
    PdsEventIdentity::new(namespace, provenance)
}

#[test]
fn namespace_and_provenance_mutations_change_identity() {
    let fixture = repository_fixture();
    for index in 0..8 {
        let changed = mutated_event(&fixture.event, index);
        assert_ne!(
            changed.identity().expect("changed identity"),
            fixture.event.identity().expect("fixture identity")
        );
        assert!(matches!(
            fixture.witness.verify(&changed),
            Err(PdsEventFailure::IncompleteProof { .. })
        ));
    }
}

fn scope() -> PdsEventAuthScope {
    PdsEventAuthScope::PublicSync {
        capability_identity: "public-capability".to_owned(),
        declaration_revision: 1,
    }
}

fn make_coverage(
    generation: &str,
    revision: u64,
    auth_scope: PdsEventAuthScope,
) -> PdsEventCoverage {
    PdsEventCoverage::new(
        "source".to_owned(),
        generation.to_owned(),
        vec!["did:plc:alice".to_owned()],
        vec!["#commit".to_owned()],
        auth_scope,
        100,
        revision,
    )
    .expect("coverage")
}

fn make_cursor(event: &PdsEventIdentity, generation: &str, sequence: u64) -> PdsEventCursor {
    PdsEventCursor::new(event.namespace().clone(), generation.to_owned(), sequence).expect("cursor")
}

#[test]
fn delivery_subscription_coverage_auth_capability_mutations_fail_typed() {
    let event = repository_fixture().event;
    let coverage = make_coverage("generation-1", 7, scope());
    let scope = scope();
    let cursor = make_cursor(&event, "generation-1", 42);
    let delivery = PdsDeliveryWitness::verify_delivery(
        &event,
        &coverage,
        scope.clone(),
        "public-capability".to_owned(),
        cursor.clone(),
    )
    .expect("delivery Witness");
    assert!(delivery
        .verify(&event, &coverage, &scope, "public-capability", &cursor)
        .is_ok());
    assert!(matches!(
        delivery.verify(
            &event,
            &coverage,
            &scope,
            "public-capability",
            &make_cursor(&event, "generation-2", 42)
        ),
        Err(PdsEventFailure::SourceGenerationMismatch)
    ));
    assert!(matches!(
        delivery.verify(
            &event,
            &coverage,
            &scope,
            "public-capability",
            &make_cursor(&event, "generation-1", 43)
        ),
        Err(PdsEventFailure::FutureCursor)
    ));
    let changed_coverage = make_coverage("generation-1", 8, scope.clone());
    assert!(matches!(
        delivery.verify(
            &event,
            &changed_coverage,
            &scope,
            "public-capability",
            &cursor
        ),
        Err(PdsEventFailure::CoverageMismatch)
    ));
    let authenticated = PdsEventAuthScope::AuthenticatedAccount {
        did: "did:plc:alice".to_owned(),
        capability_identity: "account-capability".to_owned(),
        revocation_observation_revision: 1,
    };
    assert!(matches!(
        delivery.verify(
            &event,
            &coverage,
            &authenticated,
            "public-capability",
            &cursor
        ),
        Err(PdsEventFailure::AuthenticationFailure)
    ));
    let subscription = PdsSubscriptionWitness::verify_subscription(
        "subscription-1".to_owned(),
        &coverage,
        scope.clone(),
        "public-capability".to_owned(),
        "generation-1".to_owned(),
    )
    .expect("subscription Witness");
    assert!(matches!(
        subscription.verify(&coverage, &scope, "public-capability", "generation-2"),
        Err(PdsEventFailure::SourceGenerationMismatch)
    ));
    assert!(matches!(
        subscription.verify(
            &changed_coverage,
            &scope,
            "public-capability",
            "generation-1"
        ),
        Err(PdsEventFailure::CoverageMismatch)
    ));
}

#[test]
fn repository_event_verifier_rejects_missing_commit_mst_record_and_payload() {
    let fixture = repository_fixture();
    let empty = MemoryBlockStore::new();
    assert!(matches!(
        verify_repository_event(
            &empty,
            &fixture.event,
            &fixture.commit_cid,
            None,
            &fixture.car
        ),
        Err(PdsEventFailure::IncompleteProof { .. })
    ));

    let mut corrupted_mst = fixture.store.clone();
    let commit_bytes = corrupted_mst
        .read_block(&fixture.commit_cid)
        .expect("read")
        .expect("commit");
    let commit = neco_atproto_repo::CommitData::decode(&commit_bytes).expect("commit");
    corrupted_mst.insert(commit.data().clone(), b"broken MST".to_vec());
    assert!(matches!(
        verify_repository_event(
            &corrupted_mst,
            &fixture.event,
            &fixture.commit_cid,
            None,
            &fixture.car
        ),
        Err(PdsEventFailure::IncompleteProof { .. })
    ));

    let mut corrupted_record = fixture.store.clone();
    let node_bytes = corrupted_record
        .read_block(commit.data())
        .expect("read")
        .expect("MST");
    let node = neco_atproto_repo::DagCborMstDecoder
        .decode_node(&node_bytes)
        .expect("node");
    corrupted_record.insert(node.entries()[0].value().clone(), b"broken record".to_vec());
    assert!(matches!(
        verify_repository_event(
            &corrupted_record,
            &fixture.event,
            &fixture.commit_cid,
            None,
            &fixture.car
        ),
        Err(PdsEventFailure::IncompleteProof { .. })
    ));

    let mut other_payload = fixture.car.clone();
    other_payload.push(0);
    assert!(matches!(
        verify_repository_event(
            &fixture.store,
            &fixture.event,
            &fixture.commit_cid,
            None,
            &other_payload
        ),
        Err(PdsEventFailure::IncompleteProof { .. })
    ));
}

#[test]
fn serialized_witness_field_mutations_invalidate_seals() {
    let fixture = repository_fixture();
    let mut fabricated_receipt = serde_json::to_value(&fixture.receipt).expect("serialize receipt");
    fabricated_receipt["verifier_identity"] = serde_json::json!("fabricated-verifier");
    let fabricated_receipt: DurableEventReceipt =
        serde_json::from_value(fabricated_receipt).expect("deserialize receipt");
    assert_ne!(fabricated_receipt, fixture.receipt);
    for field in [
        "event_identity",
        "payload_verification",
        "repository_or_identity_receipt",
        "verifier_identity",
        "verifier_version",
    ] {
        let mut value = serde_json::to_value(&fixture.witness).expect("serialize");
        value[field] = if field == "verifier_version" {
            serde_json::json!(2)
        } else {
            serde_json::json!("mutated")
        };
        let changed: PdsEventWitness = serde_json::from_value(value).expect("deserialize");
        assert!(matches!(
            changed.verify(&fixture.event),
            Err(PdsEventFailure::IncompleteProof { .. })
        ));
    }
}

#[test]
fn identity_receipt_rejects_each_bound_field_mutation() {
    let did = neco_atproto_core::Did::new("did:plc:alice").expect("did");
    let payload =
        encode_identity_event(1, &did, "2026-07-17T00:00:00Z", None).expect("identity payload");
    let payload_cid = neco_cid::Cid::compute(neco_cid::Codec::Raw, &payload)
        .expect("CID")
        .to_multibase(neco_cid::Base::Base32Lower);
    let namespace = PdsEventNamespace::new(
        "did:web:pds.example".to_owned(),
        "https://pds.example".to_owned(),
        "com.atproto.sync.subscribeRepos".to_owned(),
    )
    .expect("namespace");
    let provenance = PdsEventProvenance::new(
        "generation-1".to_owned(),
        1,
        payload_cid,
        "#identity".to_owned(),
        "document-1".to_owned(),
    )
    .expect("provenance");
    let event = PdsEventIdentity::new(namespace, provenance);
    let (receipt, witness) = verify_identity_event(&event, did.as_str(), "document-1", &payload)
        .expect("identity receipt");
    assert!(witness.verify(&event).is_ok());
    for (field, replacement) in [
        ("receipt_identity", "other-receipt"),
        ("event_identity", "other-event"),
        ("did", "did:plc:other"),
        ("observation_revision", "document-2"),
        ("payload_cid", "other-payload"),
        ("verifier_identity", "other-verifier"),
    ] {
        let mut value = serde_json::to_value(&receipt).expect("identity receipt JSON");
        value[field] = serde_json::json!(replacement);
        let changed: DurableIdentityEventReceipt =
            serde_json::from_value(value).expect("changed identity receipt");
        assert!(
            matches!(
                DurableEventProof::Identity(changed).verify(&event),
                Err(PdsEventFailure::IncompleteProof { .. })
            ),
            "field {field}"
        );
    }
    let mut value = serde_json::to_value(&receipt).expect("identity receipt JSON");
    value["verifier_version"] = serde_json::json!(2);
    let changed: DurableIdentityEventReceipt =
        serde_json::from_value(value).expect("changed identity receipt");
    assert!(matches!(
        DurableEventProof::Identity(changed).verify(&event),
        Err(PdsEventFailure::IncompleteProof { .. })
    ));
}
