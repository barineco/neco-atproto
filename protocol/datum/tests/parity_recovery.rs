use neco_atproto_core::Cid;
use neco_atproto_datum::{MemoryParityStore, ParityCommitHook, ParityConfig, RecoveringBlockStore};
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
fn recovering_block_store_restores_missing_block() {
    let repo = "did:plc:test";
    let mut source_store = MemoryBlockStore::new();
    let record_a = b"alpha".to_vec();
    let record_b = b"beta".to_vec();
    let record_cid_a = raw_cid(&record_a);
    let record_cid_b = raw_cid(&record_b);

    source_store
        .write_block(record_cid_a.clone(), record_a.clone())
        .expect("write alpha");
    source_store
        .write_block(record_cid_b.clone(), record_b.clone())
        .expect("write beta");

    let root_cid = {
        let mut writer = MstWriter::new(&mut source_store);
        let root = writer
            .insert(None, "app.test.record/rk0", record_cid_a.clone())
            .expect("insert alpha");
        writer
            .insert(Some(&root), "app.test.record/rk1", record_cid_b.clone())
            .expect("insert beta")
    };

    let event = make_commit_event(
        root_cid.clone(),
        &[record_cid_a.clone(), record_cid_b.clone()],
    );
    let mut parity_hook = ParityCommitHook::new(
        MemoryParityStore::new(),
        ParityConfig::new(16, 4).expect("valid config"),
    );
    parity_hook
        .on_commit(repo, &event, &source_store)
        .expect("commit hook");

    let mut degraded_store = MemoryBlockStore::new();
    degraded_store
        .write_block(
            root_cid,
            source_store
                .read_block(event.commit.data())
                .expect("read root")
                .expect("root"),
        )
        .expect("copy root");
    degraded_store
        .write_block(
            record_cid_b.clone(),
            source_store
                .read_block(&record_cid_b)
                .expect("read beta")
                .expect("beta exists"),
        )
        .expect("copy beta");

    let recovering = RecoveringBlockStore::new(
        Box::new(degraded_store),
        parity_hook.store().clone(),
        repo.to_owned(),
    )
    .expect("valid recovering store");

    let restored = recovering
        .read_block(&record_cid_a)
        .expect("recover alpha")
        .expect("alpha restored");
    assert_eq!(restored, record_a);
}
