#![allow(clippy::result_large_err)]

use neco_atproto_datum::{CarParity, ParityConfig, ParityGroup};
#[test]
fn checked_codeword_budgets_reject_usize_max_without_panicking() {
    for (data, parity) in [(usize::MAX, 4), (16, usize::MAX), (252, 4), (0, 4), (16, 0)] {
        let outcome = std::panic::catch_unwind(|| ParityConfig::new(data, parity));
        assert!(outcome.is_ok());
        assert!(outcome.unwrap().is_err());
    }
    assert!(ParityConfig::new(251, 4).is_ok());
    assert_eq!(ParityConfig::default().group_size(), 16);
    assert_eq!(ParityConfig::default().parity_shards(), 4);
}
#[test]
fn declared_sidecar_counts_and_shard_lengths_are_rejected_before_allocation() {
    let mut bytes = b"RSPC\x01".to_vec();
    bytes.extend_from_slice(&16u32.to_le_bytes());
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(std::panic::catch_unwind(|| CarParity::deserialize(&bytes))
        .unwrap()
        .is_err());
    let cid = neco_atproto_core::Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::Raw, b"payload")
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .unwrap();
    assert!(ParityGroup::new(0, vec![cid.clone(); 252], vec![vec![0; 2]; 4], 2).is_err());
    assert!(ParityGroup::new(0, vec![cid.clone()], vec![vec![0; 65538]; 4], 65538).is_err());
    assert!(ParityGroup::new(0, vec![cid.clone(), cid], vec![vec![0; 2]; 4], 2).is_err());
}
