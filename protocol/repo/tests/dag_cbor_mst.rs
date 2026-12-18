use neco_atproto_core::Cid;
use neco_atproto_repo::dag_cbor_mst::{encode_mst_node, DagCborMstDecoder};
use neco_atproto_repo::mst::{MstError, MstNode, MstNodeDecoder, MstNodeEntry};
use neco_cbor::{encode_dag, CborValue};
use neco_cid::{Base, Codec};

fn valid_cid(seed: &[u8]) -> String {
    neco_cid::Cid::compute(Codec::Raw, seed)
        .expect("CID")
        .to_multibase(Base::Base32Lower)
}

fn cid_link(cid: &str) -> CborValue {
    let binary = neco_cid::Cid::from_multibase(cid).unwrap().to_bytes();
    let mut payload = vec![0];
    payload.extend_from_slice(&binary);
    CborValue::Tag(42, Box::new(CborValue::Bytes(payload)))
}

fn entry(prefix_len: u64, suffix: &[u8], value: &str, tree: Option<&str>) -> CborValue {
    let tree_value = match tree {
        Some(cid) => cid_link(cid),
        None => CborValue::Null,
    };

    CborValue::Map(vec![
        (
            CborValue::Text("k".into()),
            CborValue::Bytes(suffix.to_vec()),
        ),
        (CborValue::Text("p".into()), CborValue::Unsigned(prefix_len)),
        (CborValue::Text("t".into()), tree_value),
        (CborValue::Text("v".into()), cid_link(value)),
    ])
}

fn dag_cbor_cid(bytes: &[u8]) -> Cid {
    Cid::new(
        neco_cid::Cid::compute(Codec::DagCbor, bytes)
            .expect("CID")
            .to_multibase(Base::Base32Lower),
    )
    .unwrap()
}

#[test]
fn dag_cbor_mst_decoder_decodes_valid_node() {
    let left = valid_cid(b"left");
    let value_a = valid_cid(b"value-a");
    let tree_a = valid_cid(b"tree-a");
    let value_b = valid_cid(b"value-b");
    let bytes = encode_dag(&CborValue::Map(vec![
        (
            CborValue::Text("e".into()),
            CborValue::Array(vec![
                entry(
                    0,
                    b"app.bsky.feed.like/3k7c4o5j7z2",
                    &value_a,
                    Some(&tree_a),
                ),
                entry(14, b"post/3k7c4o5j7z3", &value_b, None),
            ]),
        ),
        (CborValue::Text("l".into()), cid_link(&left)),
    ]))
    .unwrap();

    let node = DagCborMstDecoder.decode_node(&bytes).unwrap();

    assert_eq!(node.left(), Some(&Cid::new(left.clone()).unwrap()));
    assert_eq!(node.entries().len(), 2);
    assert_eq!(node.entries()[0].key(), "app.bsky.feed.like/3k7c4o5j7z2");
    assert_eq!(
        node.entries()[0].value(),
        &Cid::new(value_a.clone()).unwrap()
    );
    assert_eq!(
        node.entries()[0].tree(),
        Some(&Cid::new(tree_a.clone()).unwrap())
    );
    assert_eq!(node.entries()[1].key(), "app.bsky.feed.post/3k7c4o5j7z3");
}

#[test]
fn dag_cbor_mst_decoder_rejects_unsorted_keys() {
    let value_a = valid_cid(b"unsorted-a");
    let value_b = valid_cid(b"unsorted-b");
    let bytes = encode_dag(&CborValue::Map(vec![
        (
            CborValue::Text("e".into()),
            CborValue::Array(vec![
                entry(0, b"app.bsky.feed.post/3k7c4o5j7z3", &value_a, None),
                entry(14, b"like/3k7c4o5j7z2", &value_b, None),
            ]),
        ),
        (CborValue::Text("l".into()), CborValue::Null),
    ]))
    .unwrap();

    let error = DagCborMstDecoder.decode_node(&bytes).unwrap_err();

    assert_eq!(error, MstError::UnsortedKeys);
}

#[test]
fn dag_cbor_mst_decoder_rejects_invalid_prefix_length() {
    let value_a = valid_cid(b"prefix-a");
    let value_b = valid_cid(b"prefix-b");
    let bytes = encode_dag(&CborValue::Map(vec![
        (
            CborValue::Text("e".into()),
            CborValue::Array(vec![
                entry(0, b"app.bsky.feed.post/3k7c4o5j7z3", &value_a, None),
                entry(999, b"x", &value_b, None),
            ]),
        ),
        (CborValue::Text("l".into()), CborValue::Null),
    ]))
    .unwrap();

    let error = DagCborMstDecoder.decode_node(&bytes).unwrap_err();

    assert_eq!(error, MstError::InvalidPrefixLength);
}

#[test]
fn dag_cbor_mst_decoder_rejects_empty_suffix() {
    let value_a = valid_cid(b"empty-a");
    let value_b = valid_cid(b"empty-b");
    let bytes = encode_dag(&CborValue::Map(vec![
        (
            CborValue::Text("e".into()),
            CborValue::Array(vec![
                entry(0, b"app.bsky.feed.post/3k7c4o5j7z3", &value_a, None),
                entry(10, b"", &value_b, None),
            ]),
        ),
        (CborValue::Text("l".into()), CborValue::Null),
    ]))
    .unwrap();

    let error = DagCborMstDecoder.decode_node(&bytes).unwrap_err();

    assert_eq!(error, MstError::InvalidStructure);
}

#[test]
fn dag_cbor_mst_decoder_rejects_invalid_utf8_key() {
    let value_a = valid_cid(b"utf8-a");
    let bytes = encode_dag(&CborValue::Map(vec![
        (
            CborValue::Text("e".into()),
            CborValue::Array(vec![entry(0, &[0xFF, 0xFE], &value_a, None)]),
        ),
        (CborValue::Text("l".into()), CborValue::Null),
    ]))
    .unwrap();

    let error = DagCborMstDecoder.decode_node(&bytes).unwrap_err();

    assert!(matches!(error, MstError::InvalidUtf8(_)));
}

#[test]
fn dag_cbor_mst_encoder_roundtrips_node_and_preserves_cid() {
    let left = Cid::new(valid_cid(b"encode-left")).unwrap();
    let value_a = Cid::new(valid_cid(b"encode-value-a")).unwrap();
    let tree_a = Cid::new(valid_cid(b"encode-tree-a")).unwrap();
    let value_b = Cid::new(valid_cid(b"encode-value-b")).unwrap();
    let node = MstNode::new(
        Some(left),
        vec![
            MstNodeEntry::new(
                "app.bsky.feed.like/3k7c4o5j7z2".into(),
                value_a,
                Some(tree_a),
            ),
            MstNodeEntry::new("app.bsky.feed.post/3k7c4o5j7z3".into(), value_b, None),
        ],
    );

    let encoded = encode_mst_node(&node).unwrap();
    let decoded = DagCborMstDecoder.decode_node(&encoded).unwrap();

    assert_eq!(decoded, node);
    assert_eq!(
        dag_cbor_cid(&encoded),
        dag_cbor_cid(&encode_mst_node(&decoded).unwrap())
    );
}
