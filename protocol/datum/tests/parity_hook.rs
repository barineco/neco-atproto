use neco_atproto_core::Cid;
use neco_atproto_datum::{MemoryParityStore, ParityCommitHook, ParityConfig, ParityStore};
use neco_atproto_identity::EcdsaSignature;
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::commit_data::UnsignedCommitData;
use neco_atproto_repo::commit_manager::{CommitEvent, CommitHook, RepoOp};
use neco_atproto_repo::MstWriter;

fn raw_cid(seed: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::Raw, seed)
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .expect("valid cid")
}

fn make_commit_event(root_cid: Cid, record_cids: &[Cid]) -> CommitEvent {
    CommitEvent {
        commit_cid: raw_cid(b"commit"),
        prev: None,
        commit: UnsignedCommitData::new(
            "did:plc:test".to_owned(),
            "2222222222222".to_owned(),
            root_cid,
            None,
        )
        .expect("valid commit data")
        .with_sig(EcdsaSignature::from_array([0; 64])),
        ops: record_cids
            .iter()
            .enumerate()
            .map(|(index, cid)| RepoOp::Create {
                path: format!("app.test.record/rk{index}"),
                cid: cid.clone(),
            })
            .collect(),
    }
}

#[test]
fn parity_hook_rebuilds_groups_from_commit_root() {
    let mut block_store = MemoryBlockStore::new();
    let record_cid_a = raw_cid(b"alpha");
    let record_cid_b = raw_cid(b"beta");

    block_store
        .write_block(record_cid_a.clone(), b"alpha".to_vec())
        .expect("write alpha");
    block_store
        .write_block(record_cid_b.clone(), b"beta".to_vec())
        .expect("write beta");

    let root_cid = {
        let mut writer = MstWriter::new(&mut block_store);
        let root = writer
            .insert(None, "app.test.record/rk0", record_cid_a.clone())
            .expect("insert first record");
        writer
            .insert(Some(&root), "app.test.record/rk1", record_cid_b.clone())
            .expect("insert second record")
    };

    let event = make_commit_event(
        root_cid.clone(),
        &[record_cid_a.clone(), record_cid_b.clone()],
    );
    let mut hook = ParityCommitHook::new(
        MemoryParityStore::new(),
        ParityConfig::new(16, 4).expect("valid config"),
    );
    hook.on_commit("did:plc:test", &event, &block_store)
        .expect("commit hook");

    let group = hook
        .store()
        .get_group_for_block("did:plc:test", &root_cid)
        .expect("load parity group")
        .expect("group exists");

    assert_eq!(group.block_cids().len(), 3);
    assert!(group.block_cids().contains(&root_cid));
    assert!(group.block_cids().contains(&record_cid_a));
    assert!(group.block_cids().contains(&record_cid_b));
    assert_eq!(group.parity_shards().len(), 4);
}
