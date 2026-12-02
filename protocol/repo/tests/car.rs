use neco_atproto_core::Cid;
use neco_atproto_repo::car::{CarArchive, CarBlock, CarDecodeError};
use neco_cid::{Base, Codec};

#[test]
fn car_archive_from_bytes_roundtrip() {
    let root = Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, &[0x01, 0x02, 0x03])
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    let other = Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, &[0x04, 0x05])
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    let expected = CarArchive::from_blocks(
        vec![root.clone()],
        vec![
            CarBlock::new(root.clone(), vec![0x01, 0x02, 0x03]),
            CarBlock::new(other.clone(), vec![0x04, 0x05]),
        ],
    )
    .unwrap();

    let bytes = expected.to_bytes().unwrap();
    let decoded = CarArchive::from_bytes(&bytes).unwrap();

    assert_eq!(decoded.roots(), expected.roots());

    let mut decoded_blocks = decoded
        .blockstore()
        .iter()
        .map(|(cid, bytes)| (cid.clone(), bytes.to_vec()))
        .collect::<Vec<_>>();
    decoded_blocks.sort_by(|(left, _), (right, _)| left.as_str().cmp(right.as_str()));

    let mut expected_blocks = expected
        .blockstore()
        .iter()
        .map(|(cid, bytes)| (cid.clone(), bytes.to_vec()))
        .collect::<Vec<_>>();
    expected_blocks.sort_by(|(left, _), (right, _)| left.as_str().cmp(right.as_str()));

    assert_eq!(decoded_blocks, expected_blocks);
}

#[test]
fn car_archive_from_bytes_rejects_invalid_car() {
    let error = CarArchive::from_bytes(b"not-a-car").unwrap_err();

    assert!(matches!(error, CarDecodeError::InvalidCar(_)));
}

#[test]
fn car_archive_rejects_missing_root_block() {
    let root = Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, &[0x03])
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();
    let other = Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, &[0x01, 0x02])
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap();

    let error = CarArchive::from_blocks(
        vec![root.clone()],
        vec![CarBlock::new(other, vec![0x01, 0x02])],
    )
    .unwrap_err();

    assert!(matches!(error, CarDecodeError::MissingRoot(ref cid) if cid == &root));
}
