use neco_atproto_core::{Cid, Nsid, RecordKey};
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::car::{CarArchive, CarBlock, CarDecodeError};
use neco_atproto_repo::cid_bridge::core_cid_to_binary;
use neco_atproto_repo::commit_sign::SecpCommitSigner;
use neco_atproto_repo::commit_verify::SigningKey;
use neco_atproto_repo::mutation::{MutationBatch, RepoWrite};
use neco_atproto_repo::record::RecordLocator;
use neco_atproto_repo::{
    build_record_proof_car, verify_record_proof_car, CurrentHeadSnapshot, RecordProofError,
    RecordProofLimits, RecordProofOutcome,
};

fn cid_for_record(bytes: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &record_bytes(bytes))
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .unwrap()
}

fn locator(rkey: &str) -> RecordLocator {
    RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice123").unwrap(),
        Nsid::new("app.bsky.feed.post").unwrap(),
        RecordKey::new(rkey).unwrap(),
    )
}

fn repository() -> (MemoryBlockStore, Cid, Cid, neco_secp::PublicKey) {
    let signer = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([31; 32]).unwrap());
    let public = signer.public_key().unwrap();
    let mut store = MemoryBlockStore::new();
    let record_cid = cid_for_record(b"proof-record");
    store
        .write_block(record_cid.clone(), record_bytes(b"proof-record"))
        .unwrap();
    let prepared = MutationBatch::new(
        vec![RepoWrite::create(
            locator("3k7c4o5j7z2"),
            record_cid.clone(),
            None,
        )],
        None,
    )
    .apply(
        &store,
        &signer,
        None,
        "did:plc:alice123",
        &neco_atproto_core::Tid::next(None, 1, 0).unwrap(),
    )
    .unwrap();
    let publication = prepared.into_publication();
    let commit_cid = publication.signed_commit_cid().clone();
    for (cid, bytes) in publication.staged_blocks() {
        store.write_block(cid.clone(), bytes.clone()).unwrap();
    }
    (store, commit_cid, record_cid, public)
}

fn snapshot(store: &MemoryBlockStore, commit: &Cid) -> CurrentHeadSnapshot {
    CurrentHeadSnapshot::verify(store, "did:plc:alice123", commit.clone(), "generation-1").unwrap()
}

fn limits() -> RecordProofLimits {
    RecordProofLimits {
        max_total_bytes: 1_000_000,
        max_block_count: 100,
        max_block_bytes: 100_000,
        max_depth: 100,
    }
}

#[test]
fn inclusion_and_exclusion_proofs_roundtrip() {
    let (store, commit, record, public) = repository();
    let key = SigningKey::new(
        neco_atproto_identity::KeyAlgorithm::Secp256k1,
        &public.to_sec1_bytes(),
    )
    .unwrap();
    let snapshot = snapshot(&store, &commit);
    let inclusion_path = "app.bsky.feed.post/3k7c4o5j7z2";
    let exclusion_path = "app.bsky.feed.post/3k7c4o5j7z9";

    let (inclusion, outcome) =
        build_record_proof_car(&store, &snapshot, inclusion_path, limits()).unwrap();
    assert_eq!(outcome, RecordProofOutcome::Inclusion(record.clone()));
    verify_record_proof_car(
        &inclusion,
        &snapshot,
        &snapshot,
        inclusion_path,
        RecordProofOutcome::Inclusion(record),
        &key,
        limits(),
    )
    .unwrap();

    let (exclusion, outcome) =
        build_record_proof_car(&store, &snapshot, exclusion_path, limits()).unwrap();
    assert_eq!(outcome, RecordProofOutcome::Exclusion);
    verify_record_proof_car(
        &exclusion,
        &snapshot,
        &snapshot,
        exclusion_path,
        RecordProofOutcome::Exclusion,
        &key,
        limits(),
    )
    .unwrap();
}

#[test]
fn path_and_signature_substitution_are_rejected() {
    let (store, commit, record, public) = repository();
    let path = "app.bsky.feed.post/3k7c4o5j7z2";
    let snapshot = snapshot(&store, &commit);
    let (proof, _) = build_record_proof_car(&store, &snapshot, path, limits()).unwrap();

    let path_error = verify_record_proof_car(
        &proof,
        &snapshot,
        &snapshot,
        "app.bsky.feed.post/3k7c4o5j7z9",
        RecordProofOutcome::Inclusion(record.clone()),
        &SigningKey::new(
            neco_atproto_identity::KeyAlgorithm::Secp256k1,
            &public.to_sec1_bytes(),
        )
        .unwrap(),
        limits(),
    )
    .unwrap_err();
    assert!(matches!(
        path_error,
        RecordProofError::OutcomeMismatch { .. }
    ));

    let wrong_public = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([32; 32]).unwrap())
        .public_key()
        .unwrap();
    let signature_error = verify_record_proof_car(
        &proof,
        &snapshot,
        &snapshot,
        path,
        RecordProofOutcome::Inclusion(record),
        &SigningKey::new(
            neco_atproto_identity::KeyAlgorithm::Secp256k1,
            &wrong_public.to_sec1_bytes(),
        )
        .unwrap(),
        limits(),
    )
    .unwrap_err();
    assert!(matches!(
        signature_error,
        RecordProofError::CommitSignature(_)
    ));
}

#[test]
fn missing_and_corrupt_covering_nodes_are_rejected() {
    let (store, commit, record, public) = repository();
    let path = "app.bsky.feed.post/3k7c4o5j7z2";
    let snapshot = snapshot(&store, &commit);
    let (proof, _) = build_record_proof_car(&store, &snapshot, path, limits()).unwrap();
    let archive = CarArchive::from_bytes(&proof).unwrap();
    let mst_cid = archive
        .blockstore()
        .iter()
        .find_map(|(cid, bytes)| {
            (cid != &commit && cid != &record && bytes != b"proof-record").then(|| cid.clone())
        })
        .unwrap();
    let retained = archive
        .blockstore()
        .iter()
        .filter(|(cid, _)| *cid != &mst_cid)
        .map(|(cid, bytes)| CarBlock::new(cid.clone(), bytes.to_vec()))
        .collect();
    let missing = CarArchive::from_blocks(vec![commit.clone()], retained)
        .unwrap()
        .to_bytes()
        .unwrap();
    assert!(verify_record_proof_car(
        &missing,
        &snapshot,
        &snapshot,
        path,
        RecordProofOutcome::Inclusion(record.clone()),
        &SigningKey::new(
            neco_atproto_identity::KeyAlgorithm::Secp256k1,
            &public.to_sec1_bytes(),
        )
        .unwrap(),
        limits(),
    )
    .is_err());

    let corrupted = archive
        .blockstore()
        .iter()
        .map(|(cid, bytes)| {
            let mut bytes = bytes.to_vec();
            if cid == &mst_cid {
                bytes[0] ^= 1;
            }
            (core_cid_to_binary(cid).unwrap(), bytes)
        })
        .collect::<Vec<_>>();
    let roots = vec![core_cid_to_binary(&commit).unwrap()];
    let borrowed = corrupted
        .iter()
        .map(|(cid, bytes)| (cid.clone(), bytes.as_slice()))
        .collect::<Vec<_>>();
    let corrupt = neco_car::write_v1(&roots, &borrowed).unwrap();
    assert!(matches!(
        verify_record_proof_car(
            &corrupt,
            &snapshot,
            &snapshot,
            path,
            RecordProofOutcome::Inclusion(record),
            &SigningKey::new(
                neco_atproto_identity::KeyAlgorithm::Secp256k1,
                &public.to_sec1_bytes(),
            )
            .unwrap(),
            limits(),
        ),
        Err(RecordProofError::CarDecode(
            CarDecodeError::BlockCidMismatch(_)
        ))
    ));
}

#[test]
fn stale_snapshot_and_each_limit_are_rejected() {
    let (store, commit, record, public) = repository();
    let snapshot = snapshot(&store, &commit);
    let path = "app.bsky.feed.post/3k7c4o5j7z2";
    let (proof, _) = build_record_proof_car(&store, &snapshot, path, limits()).unwrap();
    let stale = CurrentHeadSnapshot::verify(
        &store,
        snapshot.did(),
        snapshot.signed_commit_cid().clone(),
        "generation-2",
    )
    .unwrap();
    assert!(matches!(
        verify_record_proof_car(
            &proof,
            &snapshot,
            &stale,
            path,
            RecordProofOutcome::Inclusion(record.clone()),
            &SigningKey::new(
                neco_atproto_identity::KeyAlgorithm::Secp256k1,
                &public.to_sec1_bytes(),
            )
            .unwrap(),
            limits(),
        ),
        Err(RecordProofError::StaleHeadSnapshot)
    ));

    for constrained in [
        RecordProofLimits {
            max_total_bytes: 1,
            ..limits()
        },
        RecordProofLimits {
            max_block_count: 1,
            ..limits()
        },
        RecordProofLimits {
            max_block_bytes: 1,
            ..limits()
        },
        RecordProofLimits {
            max_depth: 0,
            ..limits()
        },
    ] {
        let failure = build_record_proof_car(&store, &snapshot, path, constrained).unwrap_err();
        assert!(match failure {
            RecordProofError::LimitExceeded => true,
            RecordProofError::Mst(neco_atproto_repo::mst::MstError::Verification(cause)) => {
                matches!(*cause, neco_atproto_repo::MstVerifyError::BudgetExceeded(_))
            }
            _ => false,
        });
    }

    for constrained in [
        RecordProofLimits {
            max_total_bytes: proof.len() - 1,
            ..limits()
        },
        RecordProofLimits {
            max_block_count: 1,
            ..limits()
        },
        RecordProofLimits {
            max_block_bytes: 1,
            ..limits()
        },
        RecordProofLimits {
            max_depth: 0,
            ..limits()
        },
    ] {
        assert!(matches!(
            verify_record_proof_car(
                &proof,
                &snapshot,
                &snapshot,
                path,
                RecordProofOutcome::Inclusion(record.clone()),
                &SigningKey::new(
                    neco_atproto_identity::KeyAlgorithm::Secp256k1,
                    &public.to_sec1_bytes(),
                )
                .unwrap(),
                constrained,
            ),
            Err(RecordProofError::LimitExceeded)
        ));
    }
}

#[test]
fn root_and_did_substitution_are_rejected_independently() {
    let (store, commit, record, public) = repository();
    let snapshot = snapshot(&store, &commit);
    let path = "app.bsky.feed.post/3k7c4o5j7z2";
    let (proof, _) = build_record_proof_car(&store, &snapshot, path, limits()).unwrap();
    let archive = CarArchive::from_bytes(&proof).unwrap();
    let blocks = archive
        .blockstore()
        .iter()
        .map(|(cid, bytes)| CarBlock::new(cid.clone(), bytes.to_vec()))
        .collect();
    let wrong_root = CarArchive::from_blocks(vec![record.clone()], blocks)
        .unwrap()
        .to_bytes()
        .unwrap();
    assert!(matches!(
        verify_record_proof_car(
            &wrong_root,
            &snapshot,
            &snapshot,
            path,
            RecordProofOutcome::Inclusion(record.clone()),
            &SigningKey::new(
                neco_atproto_identity::KeyAlgorithm::Secp256k1,
                &public.to_sec1_bytes(),
            )
            .unwrap(),
            limits(),
        ),
        Err(RecordProofError::RootCidMismatch)
    ));

    let wrong_did =
        CurrentHeadSnapshot::verify(&store, "did:plc:mallory123", commit, snapshot.generation());
    assert!(matches!(
        wrong_did,
        Err(RecordProofError::CommitDidMismatch)
    ));
}

fn record_bytes(seed: &[u8]) -> Vec<u8> {
    neco_cbor::encode_dag(&neco_cbor::CborValue::Map(vec![
        (
            neco_cbor::CborValue::Text("$type".into()),
            neco_cbor::CborValue::Text("app.bsky.feed.post".into()),
        ),
        (
            neco_cbor::CborValue::Text("payload".into()),
            neco_cbor::CborValue::Bytes(seed.to_vec()),
        ),
    ]))
    .unwrap()
}
