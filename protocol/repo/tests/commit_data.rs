use neco_atproto_core::{Cid, Did, Tid};
use neco_atproto_repo::commit_data::{CommitData, CommitDecodeError, UnsignedCommitData};
use neco_cbor::{encode_dag, CborValue};
use neco_cid::{Base, Codec};

fn valid_cid(seed: &[u8]) -> String {
    neco_cid::Cid::compute(Codec::DagCbor, seed)
        .expect("CID")
        .to_multibase(Base::Base32Lower)
}

fn cid_link(cid: &str) -> CborValue {
    let binary = neco_cid::Cid::from_multibase(cid).unwrap().to_bytes();
    let mut payload = vec![0];
    payload.extend_from_slice(&binary);
    CborValue::Tag(42, Box::new(CborValue::Bytes(payload)))
}

fn commit_bytes(version: u64) -> Vec<u8> {
    let data = valid_cid(b"commit-data");
    let prev = valid_cid(b"commit-prev");

    encode_dag(&CborValue::Map(vec![
        (CborValue::Text("data".into()), cid_link(&data)),
        (
            CborValue::Text("did".into()),
            CborValue::Text("did:plc:alice123".into()),
        ),
        (CborValue::Text("prev".into()), cid_link(&prev)),
        (
            CborValue::Text("rev".into()),
            CborValue::Text("3k7c4o5j7z2ab".into()),
        ),
        (CborValue::Text("sig".into()), CborValue::Bytes(vec![1; 64])),
        (
            CborValue::Text("version".into()),
            CborValue::Unsigned(version),
        ),
    ]))
    .unwrap()
}

#[test]
fn commit_data_decode_accepts_version_3() {
    let commit = CommitData::decode(&commit_bytes(3)).unwrap();

    assert_eq!(commit.version(), 3);
    assert_eq!(commit.did(), &Did::new("did:plc:alice123").unwrap());
    assert_eq!(commit.rev(), &Tid::new("3k7c4o5j7z2ab").unwrap());
    assert_eq!(commit.data(), &Cid::new(valid_cid(b"commit-data")).unwrap());
    assert_eq!(
        commit.prev(),
        Some(&Cid::new(valid_cid(b"commit-prev")).unwrap())
    );
    assert_eq!(commit.sig().as_bytes(), &[1; 64]);
}

#[test]
fn commit_data_decode_rejects_unsupported_version() {
    let error = CommitData::decode(&commit_bytes(2)).unwrap_err();

    assert_eq!(error, CommitDecodeError::UnsupportedVersion(2));
}

#[test]
fn commit_data_decode_rejects_missing_required_field() {
    let data = valid_cid(b"missing-data");
    let bytes = encode_dag(&CborValue::Map(vec![
        (CborValue::Text("data".into()), cid_link(&data)),
        (
            CborValue::Text("did".into()),
            CborValue::Text("did:plc:alice123".into()),
        ),
        (CborValue::Text("sig".into()), CborValue::Bytes(vec![1; 64])),
        (CborValue::Text("version".into()), CborValue::Unsigned(3)),
    ]))
    .unwrap();

    let error = CommitData::decode(&bytes).unwrap_err();

    assert!(
        matches!(error, CommitDecodeError::MissingField(field) if field == "prev" || field == "rev")
    );
}

#[test]
fn commit_data_new_sets_expected_defaults() {
    let data = Cid::new(valid_cid(b"commit-data-new")).unwrap();
    let prev = Cid::new(valid_cid(b"commit-prev-new")).unwrap();

    let commit = UnsignedCommitData::new(
        "did:plc:alice123".into(),
        "3k7c4o5j7z2ab".into(),
        data.clone(),
        Some(prev.clone()),
    )
    .expect("valid commit");

    assert_eq!(commit.version(), 3);
    assert_eq!(commit.did(), &Did::new("did:plc:alice123").unwrap());
    assert_eq!(commit.rev(), &Tid::new("3k7c4o5j7z2ab").unwrap());
    assert_eq!(commit.data(), &data);
    assert_eq!(commit.prev(), Some(&prev));
}
