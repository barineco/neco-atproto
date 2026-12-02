use neco_atproto_core::Cid;
use neco_atproto_core::{Nsid, RecordKey};
use neco_atproto_datum::{encode_car_parity, recover_car, CarParity, ParityConfig, ParityGroup};
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::car::{export_repo, import_repo};
use neco_atproto_repo::commit_manager::CommitManager;
use neco_atproto_repo::commit_sign::SecpCommitSigner;
use neco_atproto_repo::mutation::RepoWrite;
use neco_atproto_repo::record::RecordLocator;

fn apply_published(
    manager: &mut CommitManager<MemoryBlockStore>,
    writes: Vec<RepoWrite>,
    signer: &SecpCommitSigner,
) {
    let revision =
        neco_atproto_core::Tid::next(manager.head().map(|(_, commit)| commit.rev()), 1, 0).unwrap();
    let publication = manager
        .apply(writes, signer, &revision)
        .expect("apply repo write")
        .into_publication();
    for (cid, bytes) in publication.staged_blocks() {
        manager
            .store_mut()
            .write_block(cid.clone(), bytes.clone())
            .expect("publish block");
    }
    manager
        .adopt_published(&publication)
        .expect("adopt publication");
}

fn raw_cid(seed: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::Raw, seed)
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .expect("valid cid")
}

struct RepoFixture {
    store: MemoryBlockStore,
    commit_cid: Cid,
}

struct RepoHistoryFixture {
    store: MemoryBlockStore,
    first_commit_cid: Cid,
    second_commit_cid: Cid,
}

fn build_repo_fixture(record_count: usize) -> RepoFixture {
    let signer = signer();
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);

    for index in 0..record_count {
        let payload = record_bytes(format!("car-parity-record-{index:02}").as_bytes());
        let cid = cid_for_record(&payload);
        manager
            .store_mut()
            .write_block(cid.clone(), payload)
            .expect("write record block");
        apply_published(
            &mut manager,
            vec![RepoWrite::create(
                locator("app.bsky.feed.post", &format!("3k7c4o5j7z{index:02}")),
                cid,
                None,
            )],
            &signer,
        );
    }

    let (commit_cid, _) = manager
        .head()
        .map(|(cid, commit)| (cid.clone(), commit.clone()))
        .expect("head commit");

    RepoFixture {
        store: manager.store().clone(),
        commit_cid,
    }
}

fn build_repo_history_fixture() -> RepoHistoryFixture {
    let signer = signer();
    let mut manager = CommitManager::new(MemoryBlockStore::new(), "did:plc:alice123", None);

    for index in 0..4 {
        let payload = record_bytes(format!("car-parity-history-a-{index:02}").as_bytes());
        let cid = cid_for_record(&payload);
        manager
            .store_mut()
            .write_block(cid.clone(), payload)
            .expect("write first record block");
        apply_published(
            &mut manager,
            vec![RepoWrite::create(
                locator("app.bsky.feed.post", &format!("3k7c4o6j7z{index:02}")),
                cid,
                None,
            )],
            &signer,
        );
    }

    let first_commit_cid = manager
        .head()
        .map(|(cid, _)| cid.clone())
        .expect("first head commit");

    for index in 4..7 {
        let payload = record_bytes(format!("car-parity-history-b-{index:02}").as_bytes());
        let cid = cid_for_record(&payload);
        manager
            .store_mut()
            .write_block(cid.clone(), payload)
            .expect("write second record block");
        apply_published(
            &mut manager,
            vec![RepoWrite::create(
                locator("app.bsky.feed.post", &format!("3k7c4o7j7z{index:02}")),
                cid,
                None,
            )],
            &signer,
        );
    }

    let second_commit_cid = manager
        .head()
        .map(|(cid, _)| cid.clone())
        .expect("second head commit");

    RepoHistoryFixture {
        store: manager.store().clone(),
        first_commit_cid,
        second_commit_cid,
    }
}

fn signer() -> SecpCommitSigner {
    let secret = neco_secp::SecretKey::from_bytes([7; 32]).expect("secret");
    SecpCommitSigner::new(secret)
}

fn locator(collection: &str, record_key: &str) -> RecordLocator {
    RecordLocator::new(
        neco_atproto_core::Did::new("did:plc:alice123").expect("repo"),
        Nsid::new(collection).expect("collection"),
        RecordKey::new(record_key).expect("record key"),
    )
}

fn corrupt_first_block(car_bytes: &[u8]) -> Vec<u8> {
    corrupt_first_n_blocks(car_bytes, 1)
}

fn corrupt_first_n_blocks(car_bytes: &[u8], count: usize) -> Vec<u8> {
    let car = neco_car::parse_v1(car_bytes).expect("parse car");
    let (roots, blocks) = car.into_parts();
    let mut encoded_blocks = blocks
        .into_iter()
        .map(|entry| entry.into_parts())
        .collect::<Vec<_>>();
    for (_cid, data) in encoded_blocks.iter_mut().take(count) {
        data[0] ^= 0x5a;
    }
    let block_refs = encoded_blocks
        .iter()
        .map(|(cid, data)| (cid.clone(), data.as_slice()))
        .collect::<Vec<_>>();
    neco_car::write_v1(&roots, &block_refs).expect("rewrite car")
}

#[test]
fn car_parity_sidecar_roundtrip() {
    let config = ParityConfig::new(4, 2).expect("valid parity config");
    let group = ParityGroup::new(
        7,
        vec![raw_cid(b"alpha"), raw_cid(b"beta")],
        vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8]],
        4,
    )
    .expect("valid parity group");
    let parity = CarParity::new(config.clone(), vec![group.clone()]);

    let bytes = parity.serialize().expect("serialize sidecar");
    let decoded = CarParity::deserialize(&bytes).expect("deserialize sidecar");

    assert_eq!(decoded.config(), &config);
    assert_eq!(decoded.groups(), &[group]);
}

#[test]
fn encode_car_parity_builds_groups_from_exported_car() {
    let fixture = build_repo_fixture(5);
    let config = ParityConfig::new(3, 2).expect("valid parity config");
    let car_bytes = export_repo(&fixture.store, &fixture.commit_cid).expect("export repo");
    let car = neco_car::parse_v1(&car_bytes).expect("parse car");
    let expected_groups = car.blocks().len().div_ceil(config.group_size());

    let parity_bytes = encode_car_parity(&car_bytes, &config).expect("encode car parity");
    let decoded = CarParity::deserialize(&parity_bytes).expect("deserialize sidecar");

    assert_eq!(decoded.config(), &config);
    assert_eq!(decoded.groups().len(), expected_groups);
    assert!(decoded
        .groups()
        .iter()
        .all(|group| group.block_cids().len() <= config.group_size()));
    assert!(decoded
        .groups()
        .iter()
        .all(|group| group.parity_shards().len() == config.parity_shards()));
}

#[test]
fn recover_car_restores_corrupted_block_for_import() {
    let fixture = build_repo_fixture(5);
    let config = ParityConfig::new(8, 4).expect("valid parity config");
    let car_bytes = export_repo(&fixture.store, &fixture.commit_cid).expect("export repo");
    let parity_bytes = encode_car_parity(&car_bytes, &config).expect("encode car parity");
    let corrupted_car = corrupt_first_block(&car_bytes);

    let recovered_car = recover_car(&corrupted_car, &parity_bytes).expect("recover car");
    let (_store, _commit, recovered_root) = import_repo(&recovered_car).expect("import recovered");

    assert_eq!(recovered_root, fixture.commit_cid);
    assert_eq!(recovered_car, car_bytes);
}

#[test]
fn recover_car_restores_four_corrupted_blocks_with_four_parity_shards() {
    let fixture = build_repo_fixture(8);
    let config = ParityConfig::new(16, 4).expect("valid parity config");
    let car_bytes = export_repo(&fixture.store, &fixture.commit_cid).expect("export repo");
    let parity_bytes = encode_car_parity(&car_bytes, &config).expect("encode car parity");
    let corrupted_car = corrupt_first_n_blocks(&car_bytes, 4);

    let recovered_car = recover_car(&corrupted_car, &parity_bytes).expect("recover car");

    assert_eq!(recovered_car, car_bytes);
}

#[test]
fn recover_car_rejects_five_corrupted_blocks_with_four_parity_shards() {
    let fixture = build_repo_fixture(8);
    let config = ParityConfig::new(16, 4).expect("valid parity config");
    let car_bytes = export_repo(&fixture.store, &fixture.commit_cid).expect("export repo");
    let parity_bytes = encode_car_parity(&car_bytes, &config).expect("encode car parity");
    let corrupted_car = corrupt_first_n_blocks(&car_bytes, 5);

    let error = recover_car(&corrupted_car, &parity_bytes).expect_err("recovery should fail");

    assert!(matches!(
        error,
        neco_atproto_datum::DatumError::ParityRecoveryFailed(_)
    ));
}

#[test]
fn recover_car_roundtrips_diff_car() {
    let fixture = build_repo_history_fixture();
    let config = ParityConfig::new(8, 4).expect("valid parity config");
    let diff_car = neco_atproto_repo::car::build_diff_car(
        &fixture.store,
        Some(&fixture.first_commit_cid),
        &fixture.second_commit_cid,
    )
    .expect("build diff car");
    let parity_bytes = encode_car_parity(&diff_car, &config).expect("encode car parity");
    let corrupted_car = corrupt_first_block(&diff_car);

    let recovered_car = recover_car(&corrupted_car, &parity_bytes).expect("recover diff car");

    assert_eq!(recovered_car, diff_car);
}

#[test]
fn encode_car_parity_supports_partial_final_group() {
    let fixture = build_repo_fixture(1);
    let config = ParityConfig::new(32, 2).expect("valid parity config");
    let car_bytes = export_repo(&fixture.store, &fixture.commit_cid).expect("export repo");
    let parity_bytes = encode_car_parity(&car_bytes, &config).expect("encode car parity");
    let decoded = CarParity::deserialize(&parity_bytes).expect("deserialize sidecar");
    let corrupted_car = corrupt_first_block(&car_bytes);

    assert_eq!(decoded.groups().len(), 1);
    assert!(decoded.groups()[0].block_cids().len() < config.group_size());

    let recovered_car = recover_car(&corrupted_car, &parity_bytes).expect("recover partial car");
    assert_eq!(recovered_car, car_bytes);
}

#[test]
fn recover_car_detects_cid_mismatch_as_erasures() {
    let fixture = build_repo_fixture(6);
    let config = ParityConfig::new(16, 4).expect("valid parity config");
    let car_bytes = export_repo(&fixture.store, &fixture.commit_cid).expect("export repo");
    let parity_bytes = encode_car_parity(&car_bytes, &config).expect("encode car parity");
    let corrupted_car = corrupt_first_n_blocks(&car_bytes, 2);

    let recovered_car = recover_car(&corrupted_car, &parity_bytes).expect("recover car");
    let (_store, _commit, recovered_root) = import_repo(&recovered_car).expect("import recovered");

    assert_eq!(recovered_root, fixture.commit_cid);
    assert_eq!(recovered_car, car_bytes);
}

fn cid_for_record(bytes: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(neco_cid::Codec::DagCbor, bytes)
            .expect("CID")
            .to_multibase(neco_cid::Base::Base32Lower),
    )
    .unwrap()
}
fn record_bytes(seed: &[u8]) -> Vec<u8> {
    assert!(seed.len() < 256);
    let mut bytes = b"\xa2\x65$type\x72app.bsky.feed.post\x67payload".to_vec();
    if seed.len() < 24 {
        bytes.push(0x40 | seed.len() as u8);
    } else {
        bytes.extend_from_slice(&[0x58, seed.len() as u8]);
    }
    bytes.extend_from_slice(seed);
    bytes
}
