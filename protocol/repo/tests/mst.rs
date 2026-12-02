use neco_atproto_core::Cid;
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::mst::{compute_key_depth, MstNodeDecoder, MstWalker};
use neco_atproto_repo::{DagCborMstDecoder, MstWriter};
use neco_cid::{Base, Codec};
use std::collections::BTreeMap;

fn tree(entries: &[(&str, &str)]) -> (MemoryBlockStore, Cid) {
    let map = entries
        .iter()
        .map(|(key, value)| ((*key).to_owned(), cid(value)))
        .collect::<BTreeMap<_, _>>();
    let mut store = MemoryBlockStore::new();
    let root = MstWriter::new(&mut store).build_map(&map).unwrap();
    (store, root)
}

fn cid(value: &str) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(Codec::Raw, value.as_bytes())
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap()
}

#[test]
fn mst_walker_finds_leaf_in_nested_subtree() {
    let right = (0..128)
        .map(|i| format!("z{i}"))
        .find(|key| compute_key_depth(key).expect("key depth") == 0)
        .unwrap();
    let (store, root) = tree(&[("blue", "root-value"), (&right, "right-value")]);
    let node = DagCborMstDecoder
        .decode_node(&store.read_block(&root).unwrap().unwrap())
        .unwrap();
    assert!(node.entries()[0].tree().is_some());
    assert_eq!(
        MstWalker::new(&store, &DagCborMstDecoder)
            .find(&root, &right)
            .unwrap(),
        Some(cid("right-value"))
    );
}

#[test]
fn mst_walker_descends_into_left_subtree_for_smaller_key() {
    let (store, root) = tree(&[("blue", "root-value"), ("2653ae71", "left-value")]);
    let node = DagCborMstDecoder
        .decode_node(&store.read_block(&root).unwrap().unwrap())
        .unwrap();
    assert!(node.left().is_some());
    assert_eq!(
        MstWalker::new(&store, &DagCborMstDecoder)
            .find(&root, "2653ae71")
            .unwrap(),
        Some(cid("left-value"))
    );
}

#[test]
fn list_by_prefix_empty_mst() {
    let (store, root) = tree(&[]);
    assert!(MstWalker::new(&store, &DagCborMstDecoder)
        .list_by_prefix(&root, "app.bsky.feed.post/", None, None)
        .unwrap()
        .is_empty());
}

#[test]
fn list_by_prefix_multiple_entries() {
    let (store, root) = tree(&[
        ("app.bsky.feed.like/aaa", "v1"),
        ("app.bsky.feed.post/aaa", "v2"),
        ("app.bsky.feed.post/bbb", "v3"),
        ("app.bsky.graph.follow/aaa", "v4"),
    ]);
    assert_eq!(
        MstWalker::new(&store, &DagCborMstDecoder)
            .list_by_prefix(&root, "app.bsky.feed.post/", None, None)
            .unwrap(),
        vec![
            ("app.bsky.feed.post/aaa".into(), cid("v2")),
            ("app.bsky.feed.post/bbb".into(), cid("v3"))
        ]
    );
}

#[test]
fn list_by_prefix_with_cursor() {
    let (store, root) = tree(&[
        ("app.bsky.feed.post/aaa", "v1"),
        ("app.bsky.feed.post/bbb", "v2"),
        ("app.bsky.feed.post/ccc", "v3"),
    ]);
    assert_eq!(
        MstWalker::new(&store, &DagCborMstDecoder)
            .list_by_prefix(
                &root,
                "app.bsky.feed.post/",
                Some("app.bsky.feed.post/aaa"),
                None
            )
            .unwrap(),
        vec![
            ("app.bsky.feed.post/bbb".into(), cid("v2")),
            ("app.bsky.feed.post/ccc".into(), cid("v3"))
        ]
    );
}

#[test]
fn list_by_prefix_with_limit() {
    let (store, root) = tree(&[
        ("app.bsky.feed.post/aaa", "v1"),
        ("app.bsky.feed.post/bbb", "v2"),
        ("app.bsky.feed.post/ccc", "v3"),
    ]);
    assert_eq!(
        MstWalker::new(&store, &DagCborMstDecoder)
            .list_by_prefix(&root, "app.bsky.feed.post/", None, Some(2))
            .unwrap(),
        vec![
            ("app.bsky.feed.post/aaa".into(), cid("v1")),
            ("app.bsky.feed.post/bbb".into(), cid("v2"))
        ]
    );
}

#[test]
fn list_by_prefix_with_cursor_and_limit() {
    let (store, root) = tree(&[
        ("app.bsky.feed.post/aaa", "v1"),
        ("app.bsky.feed.post/bbb", "v2"),
        ("app.bsky.feed.post/ccc", "v3"),
    ]);
    assert_eq!(
        MstWalker::new(&store, &DagCborMstDecoder)
            .list_by_prefix(
                &root,
                "app.bsky.feed.post/",
                Some("app.bsky.feed.post/aaa"),
                Some(1)
            )
            .unwrap(),
        vec![("app.bsky.feed.post/bbb".into(), cid("v2"))]
    );
}

#[test]
fn list_by_prefix_no_match() {
    let (store, root) = tree(&[("app.bsky.feed.like/aaa", "v1")]);
    assert!(MstWalker::new(&store, &DagCborMstDecoder)
        .list_by_prefix(&root, "app.bsky.feed.post/", None, None)
        .unwrap()
        .is_empty());
}
