use neco_atproto_core::Cid;
use neco_atproto_repo::blockstore::MemoryBlockStore;
use neco_atproto_repo::dag_cbor_mst::DagCborMstDecoder;
use neco_atproto_repo::mst::compute_key_depth;
use neco_atproto_repo::mst_verify::{verify_mst_integrity, MstVerifyError};
use neco_cbor::{encode_dag, CborValue};
use neco_cid::{Base, Codec};
use neco_sha2::Sha256;

fn raw_cid(seed: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(Codec::Raw, seed)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap()
}

fn cid_link(cid: &Cid) -> CborValue {
    let binary = neco_cid::Cid::from_multibase(cid.as_str())
        .unwrap()
        .to_bytes();
    let mut payload = Vec::with_capacity(binary.len() + 1);
    payload.push(0);
    payload.extend_from_slice(&binary);
    CborValue::Tag(42, Box::new(CborValue::Bytes(payload)))
}

fn entry(prefix_len: u64, suffix: &[u8], value: &Cid, tree: Option<&Cid>) -> CborValue {
    CborValue::Map(vec![
        (
            CborValue::Text("k".into()),
            CborValue::Bytes(suffix.to_vec()),
        ),
        (CborValue::Text("p".into()), CborValue::Unsigned(prefix_len)),
        (
            CborValue::Text("t".into()),
            match tree {
                Some(cid) => cid_link(cid),
                None => CborValue::Null,
            },
        ),
        (CborValue::Text("v".into()), cid_link(value)),
    ])
}

fn mst_block(left: Option<&Cid>, entries: Vec<CborValue>) -> Vec<u8> {
    encode_dag(&CborValue::Map(vec![
        (CborValue::Text("e".into()), CborValue::Array(entries)),
        (
            CborValue::Text("l".into()),
            match left {
                Some(cid) => cid_link(cid),
                None => CborValue::Null,
            },
        ),
    ]))
    .unwrap()
}

fn dag_cbor_cid(bytes: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, bytes)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap()
}

fn key_depth_reference(key: &str) -> usize {
    let hash = Sha256::digest(key.as_bytes()).expect("SHA-256");
    let mut depth = 0;

    for byte in hash {
        if byte >= 64 {
            break;
        }
        depth += 1;
        if byte >= 16 {
            break;
        }
        depth += 1;
        if byte >= 4 {
            break;
        }
        depth += 1;
        if byte != 0 {
            break;
        }
        depth += 1;
    }

    depth
}

#[test]
fn verify_mst_integrity_accepts_valid_tree() {
    let left_key = "app.bsky.feed.post/0010";
    let root_key = "app.bsky.feed.post/0011";
    let right_key = "app.bsky.feed.post/0012";
    assert_eq!(key_depth_reference(left_key), 0);
    assert_eq!(key_depth_reference(root_key), 1);
    assert_eq!(key_depth_reference(right_key), 0);

    let left_value = raw_cid(b"left-value");
    let root_value = raw_cid(b"root-value");
    let right_value = raw_cid(b"right-value");
    let left_bytes = mst_block(None, vec![entry(0, left_key.as_bytes(), &left_value, None)]);
    let right_bytes = mst_block(
        None,
        vec![entry(0, right_key.as_bytes(), &right_value, None)],
    );
    let left_cid = dag_cbor_cid(&left_bytes);
    let right_cid = dag_cbor_cid(&right_bytes);
    let root_bytes = mst_block(
        Some(&left_cid),
        vec![entry(0, root_key.as_bytes(), &root_value, Some(&right_cid))],
    );
    let root_cid = dag_cbor_cid(&root_bytes);

    let mut store = MemoryBlockStore::new();
    store.insert(root_cid.clone(), root_bytes);
    store.insert(left_cid, left_bytes);
    store.insert(right_cid, right_bytes);

    verify_mst_integrity(&store, &DagCborMstDecoder, &root_cid).unwrap();
}

#[test]
fn verify_mst_integrity_rejects_tampered_block_bytes() {
    let root_key = "app.bsky.feed.post/0011";
    assert_eq!(key_depth_reference(root_key), 1);

    let original_bytes = mst_block(
        None,
        vec![entry(0, root_key.as_bytes(), &raw_cid(b"original"), None)],
    );
    let root_cid = dag_cbor_cid(&original_bytes);
    let tampered_bytes = mst_block(
        None,
        vec![entry(0, root_key.as_bytes(), &raw_cid(b"tampered"), None)],
    );

    let mut store = MemoryBlockStore::new();
    store.insert(root_cid.clone(), tampered_bytes.clone());

    let error = verify_mst_integrity(&store, &DagCborMstDecoder, &root_cid).unwrap_err();

    assert_eq!(
        error,
        MstVerifyError::Store {
            cid: root_cid.clone(),
            cause: Box::new(neco_atproto_repo::blockstore::BlockStoreError::Content {
                operation: "memory read",
                cid: root_cid.clone(),
                cause: neco_atproto_repo::CidBridgeError::ContentMismatch {
                    cid: root_cid,
                    actual: dag_cbor_cid(&tampered_bytes),
                },
            }),
        }
    );
}

#[test]
fn verify_mst_integrity_rejects_key_in_wrong_depth() {
    let root_key = "app.bsky.feed.post/0011";
    let wrong_child_key = "app.bsky.feed.post/0017";
    assert_eq!(key_depth_reference(root_key), 1);
    assert_eq!(key_depth_reference(wrong_child_key), 1);

    let wrong_child_value = raw_cid(b"wrong-child-value");
    let child_bytes = mst_block(
        None,
        vec![entry(
            0,
            wrong_child_key.as_bytes(),
            &wrong_child_value,
            None,
        )],
    );
    let child_cid = dag_cbor_cid(&child_bytes);
    let root_bytes = mst_block(
        None,
        vec![entry(
            0,
            root_key.as_bytes(),
            &raw_cid(b"root-value"),
            Some(&child_cid),
        )],
    );
    let root_cid = dag_cbor_cid(&root_bytes);

    let mut store = MemoryBlockStore::new();
    store.insert(root_cid.clone(), root_bytes);
    store.insert(child_cid, child_bytes);

    let error = verify_mst_integrity(&store, &DagCborMstDecoder, &root_cid).unwrap_err();

    assert_eq!(
        error,
        MstVerifyError::DepthMismatch {
            key: wrong_child_key.to_string(),
            expected: 1,
            actual: 0,
        }
    );
}

#[test]
fn verify_mst_integrity_rejects_empty_non_root_node() {
    let root_key = "app.bsky.feed.post/0011";
    assert_eq!(key_depth_reference(root_key), 1);

    let empty_child_bytes = mst_block(None, vec![]);
    let empty_child_cid = dag_cbor_cid(&empty_child_bytes);

    let root_bytes = mst_block(
        Some(&empty_child_cid),
        vec![entry(0, root_key.as_bytes(), &raw_cid(b"root-value"), None)],
    );
    let root_cid = dag_cbor_cid(&root_bytes);

    let mut store = MemoryBlockStore::new();
    store.insert(root_cid.clone(), root_bytes);
    store.insert(empty_child_cid, empty_child_bytes);

    let error = verify_mst_integrity(&store, &DagCborMstDecoder, &root_cid).unwrap_err();

    assert_eq!(error, MstVerifyError::EmptyNonRootNode);
}

#[test]
fn public_compute_key_depth_matches_reference_logic() {
    for key in [
        "app.bsky.feed.post/0010",
        "app.bsky.feed.post/0011",
        "app.bsky.feed.post/0012",
        "app.bsky.feed.post/0017",
    ] {
        assert_eq!(
            compute_key_depth(key).expect("key depth"),
            key_depth_reference(key)
        );
    }
}
