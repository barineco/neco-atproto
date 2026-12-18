use neco_atproto_core::Cid;
use neco_atproto_datum::{
    MemoryParityStore, ParityCommitHook, ParityConfig, ParityGroup, ParityStore,
    RecoveringBlockStore,
};
use neco_atproto_identity::EcdsaSignature;
use neco_atproto_repo::blockstore::{BlockStore, BlockStoreError, MemoryBlockStore};
use neco_atproto_repo::commit_data::UnsignedCommitData;
use neco_atproto_repo::commit_manager::{CommitEvent, CommitHook, RepoOp};
use neco_atproto_repo::mst::compute_key_depth;
use neco_atproto_repo::MstWriter;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

fn raw_cid(seed: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::Raw, seed)
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .expect("valid cid")
}

fn make_commit_event(records: &[(String, Cid)], root_cid: Cid) -> CommitEvent {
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
        ops: records
            .iter()
            .map(|(path, cid)| RepoOp::Create {
                path: path.clone(),
                cid: cid.clone(),
            })
            .collect(),
    }
}

#[derive(Clone)]
struct SharedMemoryBlockStore {
    inner: Arc<Mutex<MemoryBlockStore>>,
}

impl SharedMemoryBlockStore {
    fn new(store: MemoryBlockStore) -> Self {
        Self {
            inner: Arc::new(Mutex::new(store)),
        }
    }

    fn read_direct(&self, cid: &Cid) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .expect("shared store lock")
            .iter()
            .find(|(member, _)| *member == cid)
            .map(|(_, bytes)| bytes.to_vec())
    }
}

impl BlockStore for SharedMemoryBlockStore {
    fn read_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, BlockStoreError> {
        self.inner
            .lock()
            .map_err(|_| {
                BlockStoreError::Io("shared memory block store mutex poisoned".to_owned())
            })?
            .read_block(cid)
    }

    fn write_block(&mut self, cid: Cid, data: Vec<u8>) -> Result<(), BlockStoreError> {
        self.inner
            .lock()
            .map_err(|_| {
                BlockStoreError::Io("shared memory block store mutex poisoned".to_owned())
            })?
            .write_block(cid, data)
    }
}

struct RepoFixture {
    repo: String,
    config: ParityConfig,
    source_store: MemoryBlockStore,
    parity_store: MemoryParityStore,
    root_cid: Cid,
    record_cids: Vec<Cid>,
    groups: Vec<ParityGroup>,
    payloads: HashMap<Cid, Vec<u8>>,
}

fn build_fixture(record_count: usize, config: ParityConfig) -> RepoFixture {
    let repo = "did:plc:test".to_owned();
    let mut source_store = MemoryBlockStore::new();
    let mut payloads = HashMap::new();
    let mut record_cids = Vec::with_capacity(record_count);
    let mut records = Vec::with_capacity(record_count);

    for index in 0..record_count {
        let bytes = format!("record-{index:02}-{}", "x".repeat((index % 5) + 1)).into_bytes();
        let cid = raw_cid(&bytes);
        let key = depth_zero_record_key(index);
        source_store
            .write_block(cid.clone(), bytes.clone())
            .expect("write record block");
        payloads.insert(cid.clone(), bytes);
        record_cids.push(cid.clone());
        records.push((key, cid));
    }

    let root_cid = {
        let mut writer = MstWriter::new(&mut source_store);
        let mut root = None;
        for (key, cid) in &records {
            root = Some(
                writer
                    .insert(root.as_ref(), key, cid.clone())
                    .expect("insert record into mst"),
            );
        }
        root.expect("mst root")
    };

    payloads.insert(
        root_cid.clone(),
        source_store
            .read_block(&root_cid)
            .expect("read mst root")
            .expect("mst root exists"),
    );

    let event = make_commit_event(&records, root_cid.clone());
    let mut parity_hook = ParityCommitHook::new(MemoryParityStore::new(), config.clone());
    parity_hook
        .on_commit(&repo, &event, &source_store)
        .expect("commit hook");

    let parity_store = parity_hook.store().clone();
    let groups = collect_groups(&parity_store, &repo, &root_cid, &record_cids);

    RepoFixture {
        repo,
        config,
        source_store,
        parity_store,
        root_cid,
        record_cids,
        groups,
        payloads,
    }
}

fn depth_zero_record_key(index: usize) -> String {
    let mut suffix = 0usize;
    loop {
        let key = format!("app.test.record/rk{index:02}-{suffix:04}");
        if compute_key_depth(&key).expect("key depth") == 0 {
            return key;
        }
        suffix += 1;
    }
}

fn collect_groups(
    parity_store: &MemoryParityStore,
    repo: &str,
    root_cid: &Cid,
    record_cids: &[Cid],
) -> Vec<ParityGroup> {
    let mut groups = BTreeMap::new();
    for cid in std::iter::once(root_cid).chain(record_cids.iter()) {
        let group = parity_store
            .get_group_for_block(repo, cid)
            .expect("load parity group")
            .expect("parity group exists");
        groups.entry(group.group_id()).or_insert(group);
    }
    groups.into_values().collect()
}

fn total_group_blocks(groups: &[ParityGroup]) -> usize {
    groups.iter().map(|group| group.block_cids().len()).sum()
}

fn mutate_bytes(data: &[u8]) -> Vec<u8> {
    let mut mutated = data.to_vec();
    mutated[0] ^= 0x5a;
    mutated
}

fn degraded_store(
    source_store: &MemoryBlockStore,
    missing: &[Cid],
    corrupt: &[Cid],
) -> SharedMemoryBlockStore {
    let missing: HashSet<_> = missing.iter().cloned().collect();
    let corrupt: HashSet<_> = corrupt.iter().cloned().collect();
    let mut degraded = MemoryBlockStore::new();

    for (cid, bytes) in source_store.iter() {
        if missing.contains(cid) {
            continue;
        }

        let payload = if corrupt.contains(cid) {
            mutate_bytes(bytes)
        } else {
            bytes.to_vec()
        };

        degraded.insert(cid.clone(), payload);
    }

    SharedMemoryBlockStore::new(degraded)
}

#[test]
fn roundtrip_recovers_single_missing_block_and_preserves_cid() {
    let fixture = build_fixture(15, ParityConfig::new(16, 4).expect("valid config"));
    assert_eq!(total_group_blocks(&fixture.groups), 16);

    let missing_cid = fixture.record_cids[4].clone();
    let degraded = degraded_store(
        &fixture.source_store,
        std::slice::from_ref(&missing_cid),
        &[],
    );
    let recovering = RecoveringBlockStore::new(
        Box::new(degraded.clone()),
        fixture.parity_store.clone(),
        fixture.repo.clone(),
    )
    .expect("recovering store");

    let restored = recovering
        .read_block(&missing_cid)
        .expect("recover missing block")
        .expect("missing block restored");

    assert_eq!(restored, fixture.payloads[&missing_cid]);
    assert_eq!(raw_cid(&restored), missing_cid);
}

#[test]
fn roundtrip_recovers_max_erasures_with_four_parity_shards() {
    let fixture = build_fixture(15, ParityConfig::new(16, 4).expect("valid config"));
    let damaged = vec![
        fixture.record_cids[1].clone(),
        fixture.record_cids[5].clone(),
        fixture.record_cids[9].clone(),
        fixture.record_cids[12].clone(),
    ];
    let degraded = degraded_store(&fixture.source_store, &[], &damaged);
    let recovering = RecoveringBlockStore::new(
        Box::new(degraded.clone()),
        fixture.parity_store.clone(),
        fixture.repo.clone(),
    )
    .expect("recovering store");

    for cid in &damaged {
        let restored = recovering
            .read_block(cid)
            .expect("recover corrupted block")
            .expect("corrupted block restored");
        assert_eq!(restored, fixture.payloads[cid]);
    }
}

#[test]
fn roundtrip_returns_error_when_damage_exceeds_correction_budget() {
    let fixture = build_fixture(15, ParityConfig::new(16, 4).expect("valid config"));
    let damaged = vec![
        fixture.record_cids[0].clone(),
        fixture.record_cids[3].clone(),
        fixture.record_cids[6].clone(),
        fixture.record_cids[9].clone(),
        fixture.record_cids[12].clone(),
    ];
    let degraded = degraded_store(&fixture.source_store, &[], &damaged);
    let recovering = RecoveringBlockStore::new(
        Box::new(degraded),
        fixture.parity_store.clone(),
        fixture.repo.clone(),
    )
    .expect("recovering store");

    let error = recovering
        .read_block(&damaged[0])
        .expect_err("five damaged blocks should exceed correction budget of four parity shards");

    assert!(error.to_string().contains("exceeds correction budget"));
}

#[test]
fn roundtrip_builds_independent_groups_for_remainder_blocks() {
    let fixture = build_fixture(16, ParityConfig::new(16, 4).expect("valid config"));
    assert_eq!(total_group_blocks(&fixture.groups), 17);
    assert_eq!(fixture.groups.len(), 2);

    let first_group_cid = fixture.groups[0].block_cids()[3].clone();
    let second_group_cid = fixture.groups[1].block_cids()[0].clone();
    let degraded = degraded_store(
        &fixture.source_store,
        &[first_group_cid.clone(), second_group_cid.clone()],
        &[],
    );
    let recovering = RecoveringBlockStore::new(
        Box::new(degraded.clone()),
        fixture.parity_store.clone(),
        fixture.repo.clone(),
    )
    .expect("recovering store");

    let first = recovering
        .read_block(&first_group_cid)
        .expect("recover first group block")
        .expect("first group block restored");
    let second = recovering
        .read_block(&second_group_cid)
        .expect("recover second group block")
        .expect("second group block restored");

    assert_eq!(first, fixture.payloads[&first_group_cid]);
    assert_eq!(second, fixture.payloads[&second_group_cid]);
}

#[test]
fn roundtrip_rebuild_restores_identical_parity_groups() {
    let fixture = build_fixture(16, ParityConfig::new(16, 4).expect("valid config"));
    let original_groups = fixture.groups.clone();
    let mut parity_hook = ParityCommitHook::new(fixture.parity_store.clone(), fixture.config);

    parity_hook
        .store_mut()
        .clear(&fixture.repo)
        .expect("clear parity store");
    assert!(parity_hook
        .store()
        .get_group_for_block(&fixture.repo, &fixture.root_cid)
        .expect("query cleared parity store")
        .is_none());

    parity_hook
        .rebuild(&fixture.repo, &fixture.source_store, &fixture.root_cid)
        .expect("rebuild parity groups");

    let rebuilt_groups = collect_groups(
        parity_hook.store(),
        &fixture.repo,
        &fixture.root_cid,
        &fixture.record_cids,
    );
    assert_eq!(rebuilt_groups, original_groups);
}

#[test]
fn roundtrip_self_heals_restored_blocks_back_into_inner_store() {
    let fixture = build_fixture(15, ParityConfig::new(16, 4).expect("valid config"));
    let missing_cid = fixture.record_cids[7].clone();
    let degraded = degraded_store(
        &fixture.source_store,
        std::slice::from_ref(&missing_cid),
        &[],
    );
    let recovering = RecoveringBlockStore::new(
        Box::new(degraded.clone()),
        fixture.parity_store.clone(),
        fixture.repo.clone(),
    )
    .expect("recovering store");

    let restored = recovering
        .read_block(&missing_cid)
        .expect("recover missing block")
        .expect("missing block restored");

    assert_eq!(restored, fixture.payloads[&missing_cid]);
    assert_eq!(
        degraded.read_direct(&missing_cid),
        Some(fixture.payloads[&missing_cid].clone())
    );
}

#[test]
fn roundtrip_detects_cid_mismatch_and_falls_back_to_parity_recovery() {
    let fixture = build_fixture(15, ParityConfig::new(16, 4).expect("valid config"));
    let corrupted_cid = fixture.record_cids[5].clone();
    let degraded = degraded_store(
        &fixture.source_store,
        &[],
        std::slice::from_ref(&corrupted_cid),
    );

    assert_ne!(
        degraded.read_direct(&corrupted_cid),
        Some(fixture.payloads[&corrupted_cid].clone())
    );

    let recovering = RecoveringBlockStore::new(
        Box::new(degraded.clone()),
        fixture.parity_store.clone(),
        fixture.repo.clone(),
    )
    .expect("recovering store");

    let restored = recovering
        .read_block(&corrupted_cid)
        .expect("recover corrupted block")
        .expect("corrupted block restored");

    assert_eq!(restored, fixture.payloads[&corrupted_cid]);
    assert_eq!(degraded.read_direct(&corrupted_cid), Some(restored));
}
