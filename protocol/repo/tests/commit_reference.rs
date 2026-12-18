use neco_atproto_core::Tid;
use neco_atproto_identity::KeyAlgorithm;
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::commit::CommitReference;
use neco_atproto_repo::{sign_commit, MstWriter, SecpCommitSigner, SigningKey, UnsignedCommitData};
#[test]
fn commit_reference_derives_repo_revision_root_and_cid_from_signed_bytes() {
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
    let revision = Tid::next(None, 1, 0).unwrap();
    let commit = UnsignedCommitData::new(
        "did:plc:alice123".into(),
        revision.as_str().into(),
        data.clone(),
        None,
    )
    .unwrap();
    let (_, cid) = sign_commit(&signer, &commit, &mut store).unwrap();
    let bytes = store.read_block(&cid).unwrap().unwrap();
    let reference = CommitReference::from_signed_bytes(cid.clone(), &bytes, &key).unwrap();
    assert_eq!(reference.repo().as_str(), "did:plc:alice123");
    assert_eq!(reference.rev(), &revision);
    assert_eq!(reference.cid(), &cid);
    assert_eq!(reference.data(), &data);
    let mut tampered = bytes.clone();
    tampered.push(0);
    assert!(CommitReference::from_signed_bytes(cid, &tampered, &key).is_err());
}
