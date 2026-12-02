use neco_atproto_core::Cid;
use neco_atproto_datum::{MemoryParityStore, ParityConfig, ParityGroup, ParityStore};

fn raw_cid(seed: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::Raw, seed)
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .expect("valid cid")
}

#[test]
fn parity_config_default_group_size_and_shards() {
    let config = ParityConfig::default();

    assert_eq!(config.group_size(), 16);
    assert_eq!(config.parity_shards(), 4);
}

#[test]
fn memory_parity_store_replaces_and_resolves_groups() {
    let repo = "did:plc:test";
    let cid_a = raw_cid(b"a");
    let cid_b = raw_cid(b"b");
    let cid_c = raw_cid(b"c");

    let mut store = MemoryParityStore::new();
    store
        .store_groups(
            repo,
            vec![ParityGroup::new(
                7,
                vec![cid_a.clone(), cid_b.clone()],
                vec![vec![1, 2], vec![3, 4]],
                2,
            )
            .expect("valid group")],
        )
        .expect("store parity groups");

    let group = store
        .get_group_for_block(repo, &cid_b)
        .expect("read parity group")
        .expect("group exists");
    assert_eq!(group.group_id(), 7);
    assert_eq!(group.block_cids(), &[cid_a.clone(), cid_b.clone()]);

    store
        .replace_all(
            repo,
            vec![
                ParityGroup::new(8, vec![cid_c.clone()], vec![vec![9, 9]], 2).expect("valid group"),
            ],
        )
        .expect("replace parity groups");

    assert!(store
        .get_group_for_block(repo, &cid_a)
        .expect("lookup old cid")
        .is_none());
    assert_eq!(
        store
            .get_group_for_block(repo, &cid_c)
            .expect("lookup new cid")
            .expect("new group")
            .group_id(),
        8
    );

    store.clear(repo).expect("clear groups");
    assert!(store
        .get_group_for_block(repo, &cid_c)
        .expect("lookup after clear")
        .is_none());
}
