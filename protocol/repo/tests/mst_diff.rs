use neco_atproto_core::Cid;
use neco_atproto_repo::blockstore::MemoryBlockStore;
use neco_atproto_repo::dag_cbor_mst::DagCborMstDecoder;
use neco_atproto_repo::mst_diff::diff_mst;
use neco_atproto_repo::mst_write::MstWriter;
use neco_cid::{Base, Codec};

fn raw_cid(seed: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(Codec::Raw, seed)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .expect("valid cid")
}

fn build_mst(store: &mut MemoryBlockStore, entries: &[(&str, &[u8])]) -> Cid {
    let mut writer = MstWriter::new(store);
    let mut root: Option<Cid> = None;
    for (key, seed) in entries {
        root = Some(
            writer
                .insert(root.as_ref(), key, raw_cid(seed))
                .expect("insert"),
        );
    }
    match root {
        Some(cid) => cid,
        None => {
            let r = MstWriter::new(store)
                .insert(None, "\x00", raw_cid(b"dummy"))
                .expect("temp insert");
            MstWriter::new(store)
                .delete(&r, "\x00")
                .expect("temp delete")
        }
    }
}

#[test]
fn empty_mst_vs_empty_mst_returns_no_diff() {
    let mut store = MemoryBlockStore::new();
    let old_root = build_mst(&mut store, &[]);
    let new_root = build_mst(&mut store, &[]);

    let diff = diff_mst(&store, &DagCborMstDecoder, Some(&old_root), &new_root).expect("diff_mst");

    assert!(diff.is_empty());
}

#[test]
fn none_old_root_with_three_entries_returns_three_creates() {
    let mut store = MemoryBlockStore::new();
    let new_root = build_mst(
        &mut store,
        &[
            ("app.bsky.feed.post/aaaa", b"val-a"),
            ("app.bsky.feed.post/bbbb", b"val-b"),
            ("app.bsky.feed.post/cccc", b"val-c"),
        ],
    );

    let diff = diff_mst(&store, &DagCborMstDecoder, None, &new_root).expect("diff_mst");

    assert_eq!(diff.len(), 3);
    assert!(diff
        .iter()
        .all(|e| e.old_cid.is_none() && e.new_cid.is_some()));

    let paths: Vec<_> = diff.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&"app.bsky.feed.post/aaaa"));
    assert!(paths.contains(&"app.bsky.feed.post/bbbb"));
    assert!(paths.contains(&"app.bsky.feed.post/cccc"));
}

#[test]
fn same_root_returns_no_diff() {
    let mut store = MemoryBlockStore::new();
    let root = build_mst(
        &mut store,
        &[
            ("app.bsky.feed.post/aaaa", b"val-a"),
            ("app.bsky.feed.post/bbbb", b"val-b"),
        ],
    );

    let diff = diff_mst(&store, &DagCborMstDecoder, Some(&root), &root).expect("diff_mst");

    assert!(diff.is_empty());
}

#[test]
fn add_one_entry_returns_one_create() {
    let mut store = MemoryBlockStore::new();
    let old_root = build_mst(&mut store, &[("app.bsky.feed.post/aaaa", b"val-a")]);
    let new_root = build_mst(
        &mut store,
        &[
            ("app.bsky.feed.post/aaaa", b"val-a"),
            ("app.bsky.feed.post/bbbb", b"val-b"),
        ],
    );

    let diff = diff_mst(&store, &DagCborMstDecoder, Some(&old_root), &new_root).expect("diff_mst");

    assert_eq!(diff.len(), 1);
    assert_eq!(diff[0].path, "app.bsky.feed.post/bbbb");
    assert!(diff[0].old_cid.is_none());
    assert_eq!(diff[0].new_cid, Some(raw_cid(b"val-b")));
}

#[test]
fn remove_one_entry_returns_one_delete() {
    let mut store = MemoryBlockStore::new();
    let old_root = build_mst(
        &mut store,
        &[
            ("app.bsky.feed.post/aaaa", b"val-a"),
            ("app.bsky.feed.post/bbbb", b"val-b"),
        ],
    );
    let new_root = build_mst(&mut store, &[("app.bsky.feed.post/aaaa", b"val-a")]);

    let diff = diff_mst(&store, &DagCborMstDecoder, Some(&old_root), &new_root).expect("diff_mst");

    assert_eq!(diff.len(), 1);
    assert_eq!(diff[0].path, "app.bsky.feed.post/bbbb");
    assert_eq!(diff[0].old_cid, Some(raw_cid(b"val-b")));
    assert!(diff[0].new_cid.is_none());
}

#[test]
fn update_one_entry_returns_one_update() {
    let mut store = MemoryBlockStore::new();
    let old_root = build_mst(&mut store, &[("app.bsky.feed.post/aaaa", b"val-old")]);
    let new_root = build_mst(&mut store, &[("app.bsky.feed.post/aaaa", b"val-new")]);

    let diff = diff_mst(&store, &DagCborMstDecoder, Some(&old_root), &new_root).expect("diff_mst");

    assert_eq!(diff.len(), 1);
    assert_eq!(diff[0].path, "app.bsky.feed.post/aaaa");
    assert_eq!(diff[0].old_cid, Some(raw_cid(b"val-old")));
    assert_eq!(diff[0].new_cid, Some(raw_cid(b"val-new")));
}

#[test]
fn mixed_changes_return_correct_diff() {
    let mut store = MemoryBlockStore::new();
    let old_root = build_mst(
        &mut store,
        &[
            ("app.bsky.feed.post/aaaa", b"v1"),
            ("app.bsky.feed.post/bbbb", b"v2"),
            ("app.bsky.feed.post/cccc", b"v3"),
        ],
    );
    let new_root = build_mst(
        &mut store,
        &[
            ("app.bsky.feed.post/aaaa", b"v1-updated"),
            ("app.bsky.feed.post/cccc", b"v3"),
            ("app.bsky.feed.post/dddd", b"v4"),
        ],
    );

    let diff = diff_mst(&store, &DagCborMstDecoder, Some(&old_root), &new_root).expect("diff_mst");

    assert_eq!(diff.len(), 3, "got: {diff:?}");

    let find = |path: &str| diff.iter().find(|e| e.path == path).cloned();

    let aaaa = find("app.bsky.feed.post/aaaa").expect("aaaa");
    assert_eq!(aaaa.old_cid, Some(raw_cid(b"v1")));
    assert_eq!(aaaa.new_cid, Some(raw_cid(b"v1-updated")));

    let bbbb = find("app.bsky.feed.post/bbbb").expect("bbbb");
    assert_eq!(bbbb.old_cid, Some(raw_cid(b"v2")));
    assert!(bbbb.new_cid.is_none());

    let dddd = find("app.bsky.feed.post/dddd").expect("dddd");
    assert!(dddd.old_cid.is_none());
    assert_eq!(dddd.new_cid, Some(raw_cid(b"v4")));
}

#[test]
fn shared_subtree_cid_is_skipped() {
    let mut store = MemoryBlockStore::new();

    let keys: Vec<(String, Vec<u8>)> = (0..10u8)
        .map(|i| {
            (
                format!("app.bsky.feed.post/{:04}", i),
                format!("value-{}", i).into_bytes(),
            )
        })
        .collect();

    let old_root = build_mst(
        &mut store,
        &keys
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect::<Vec<_>>(),
    );

    let mut new_keys = keys.clone();
    new_keys[5].1 = b"value-5-updated".to_vec();
    let new_root = build_mst(
        &mut store,
        &new_keys
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect::<Vec<_>>(),
    );

    let diff = diff_mst(&store, &DagCborMstDecoder, Some(&old_root), &new_root).expect("diff_mst");

    assert_eq!(diff.len(), 1, "got: {diff:?}");
    assert_eq!(diff[0].path, "app.bsky.feed.post/0005");
    assert_eq!(diff[0].old_cid, Some(raw_cid(b"value-5")));
    assert_eq!(diff[0].new_cid, Some(raw_cid(b"value-5-updated")));
}
