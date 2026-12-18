use neco_atproto_core::{Cid, Tid};
use neco_atproto_identity::KeyAlgorithm;
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::commit_data::{CommitDecodeError, CommitInitError};
use neco_atproto_repo::commit_sign::P256CommitSigner;
use neco_atproto_repo::{
    sign_commit, verify_commit_signature, CommitData, CommitSigner, MstWriter, SecpCommitSigner,
    SigningKey, UnsignedCommitData,
};
use neco_cbor::{decode_dag, encode_dag, CborValue};
use neco_cid::{Base, Codec};
fn unsigned(store: &mut MemoryBlockStore) -> UnsignedCommitData {
    let data = MstWriter::new(store)
        .build_map(&Default::default())
        .unwrap();
    UnsignedCommitData::new(
        "did:plc:alice123".into(),
        Tid::next(None, 1, 0).unwrap().as_str().into(),
        data,
        None,
    )
    .unwrap()
}
#[test]
fn k256_and_p256_sign_canonical_unsigned_prehash_and_raw64_envelopes() {
    let k = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([7; 32]).unwrap());
    let p = P256CommitSigner::new(neco_p256::SecretKey::from_bytes([8; 32]).unwrap());
    let keys = [
        SigningKey::new(
            KeyAlgorithm::Secp256k1,
            &k.public_key().unwrap().to_sec1_bytes(),
        )
        .unwrap(),
        SigningKey::new(KeyAlgorithm::P256, &p.public_key().unwrap().to_sec1_bytes()).unwrap(),
    ];
    let signers: [&dyn CommitSigner; 2] = [&k, &p];
    for (signer, key) in signers.into_iter().zip(keys.iter()) {
        let mut store = MemoryBlockStore::new();
        let commit = unsigned(&mut store);
        let expected =
            neco_sha2::Sha256::digest(&commit.unsigned_bytes().unwrap()).expect("SHA-256");
        assert_eq!(
            neco_atproto_repo::VerifiedUnsignedCommit::new(&commit)
                .unwrap()
                .prehash()
                .unwrap(),
            expected
        );
        let (signed, cid) = sign_commit(signer, &commit, &mut store).unwrap();
        assert_eq!(signed.version(), 3);
        assert_eq!(signed.prev(), None);
        let bytes = store.read_block(&cid).unwrap().unwrap();
        assert_eq!(CommitData::decode(&bytes).unwrap(), signed);
        verify_commit_signature(&signed, key).unwrap();
    }
}
#[test]
fn commit_metadata_links_require_repository_roles() {
    let raw = Cid::new(
        neco_cid::Cid::compute(Codec::Raw, b"metadata")
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    let mut store = MemoryBlockStore::new();
    let commit = unsigned(&mut store);
    assert!(matches!(
        UnsignedCommitData::new(
            commit.did().as_str().into(),
            commit.rev().as_str().into(),
            raw.clone(),
            None
        ),
        Err(CommitInitError::InvalidCid(_))
    ));
    assert!(matches!(
        UnsignedCommitData::new(
            commit.did().as_str().into(),
            commit.rev().as_str().into(),
            commit.data().clone(),
            Some(raw)
        ),
        Err(CommitInitError::InvalidCid(_))
    ));
}
#[test]
fn nullable_prev_raw64_and_signed_shape_are_admitted_before_proof() {
    let signer = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([7; 32]).unwrap());
    let mut store = MemoryBlockStore::new();
    let commit = unsigned(&mut store);
    let (signed, _) = sign_commit(&signer, &commit, &mut store).unwrap();
    let value = decode_dag(&signed.signed_bytes().unwrap()).unwrap();
    let CborValue::Map(entries) = value else {
        panic!("commit map")
    };
    let mut short = entries.clone();
    for (key, value) in &mut short {
        if key.as_text() == Some("sig") {
            *value = CborValue::Bytes(vec![1; 63]);
        }
    }
    assert!(matches!(
        CommitData::decode(&encode_dag(&CborValue::Map(short)).unwrap()),
        Err(CommitDecodeError::SignatureLength(63))
    ));
    let mut extended = entries.clone();
    extended.push((CborValue::Text("other".into()), CborValue::Null));
    assert!(matches!(
        CommitData::decode(&encode_dag(&CborValue::Map(extended)).unwrap()),
        Err(CommitDecodeError::NonCanonicalShape)
    ));
    let absent = entries
        .into_iter()
        .filter(|(key, _)| key.as_text() != Some("prev"))
        .collect();
    assert!(
        matches!(CommitData::decode(&encode_dag(&CborValue::Map(absent)).unwrap()),Err(CommitDecodeError::MissingField(field)) if field=="prev")
    );
}
