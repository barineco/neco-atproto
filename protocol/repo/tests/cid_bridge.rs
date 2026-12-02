use neco_atproto_core::Cid as CoreCid;
use neco_atproto_repo::cid_bridge::{binary_cid_to_core, core_cid_to_binary};
use neco_cid::{Base, Codec};

fn valid_core_cid(seed: &[u8]) -> CoreCid {
    CoreCid::new(
        neco_cid::Cid::compute(Codec::Raw, seed)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap()
}

#[test]
fn cid_bridge_roundtrips_between_core_and_binary() {
    let core = valid_core_cid(b"cid-bridge-roundtrip");

    let binary = core_cid_to_binary(&core).unwrap();
    let roundtrip = binary_cid_to_core(&binary).unwrap();

    assert_eq!(roundtrip, core);
}
