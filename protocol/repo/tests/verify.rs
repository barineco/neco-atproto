use neco_atproto_core::{Cid, Tid};
use neco_atproto_identity::KeyAlgorithm;
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::car::{CarArchive, CarBlock};
use neco_atproto_repo::commit::CommitReference;
use neco_atproto_repo::verify::{verify_commit_reference, VerifyError};
use neco_atproto_repo::{sign_commit, MstWriter, SecpCommitSigner, SigningKey, UnsignedCommitData};

fn signed() -> (CommitReference, CarArchive, SigningKey) {
    let signer = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([7; 32]).unwrap());
    let key = SigningKey::new(
        KeyAlgorithm::Secp256k1,
        &signer.public_key().unwrap().to_sec1_bytes(),
    )
    .unwrap();
    let mut store = MemoryBlockStore::new();
    let data = MstWriter::new(&mut store)
        .build_map(&Default::default())
        .unwrap();
    let commit = UnsignedCommitData::new(
        "did:plc:alice123".into(),
        Tid::next(None, 1, 0).unwrap().as_str().into(),
        data,
        None,
    )
    .unwrap();
    let (_, cid) = sign_commit(&signer, &commit, &mut store).unwrap();
    let bytes = store.read_block(&cid).unwrap().unwrap();
    let reference = CommitReference::from_signed_bytes(cid.clone(), &bytes, &key).unwrap();
    let archive =
        CarArchive::from_blocks(vec![cid.clone()], vec![CarBlock::new(cid, bytes)]).unwrap();
    (reference, archive, key)
}
#[test]
fn proof_identity_and_root_are_derived_from_signed_commit_bytes() {
    let (reference, archive, key) = signed();
    let proof = verify_commit_reference(&reference, &archive, &key).unwrap();
    assert_eq!(proof.repo(), reference.repo());
    assert_eq!(proof.rev(), reference.rev());
    assert_eq!(proof.data(), reference.data());
}
#[test]
fn metadata_root_and_wrong_signing_key_cannot_substitute_the_signed_commit() {
    let (reference, archive, key) = signed();
    let other = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([8; 32]).unwrap());
    assert!(verify_commit_reference(
        &reference,
        &archive,
        &SigningKey::new(
            KeyAlgorithm::Secp256k1,
            &other.public_key().unwrap().to_sec1_bytes()
        )
        .unwrap()
    )
    .is_err());
    let root = Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::Raw, b"metadata")
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .unwrap();
    let bytes = reference.signed_bytes().to_vec();
    let forged = CarArchive::from_blocks(
        vec![root.clone(), reference.cid().clone()],
        vec![
            CarBlock::new(root, b"metadata".to_vec()),
            CarBlock::new(reference.cid().clone(), bytes),
        ],
    )
    .unwrap();
    assert!(matches!(
        verify_commit_reference(&reference, &forged, &key),
        Err(VerifyError::RootMismatch { .. })
    ));
}
