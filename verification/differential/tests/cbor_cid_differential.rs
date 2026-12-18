use ipld_core::ipld::Ipld;
use neco_atproto::car::{decode_car, CarLimits};
use neco_atproto::drisl::decode_drisl;
use neco_atproto_core::Cid;
use neco_atproto_identity::KeyAlgorithm;
use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::{
    build_record_proof_car, export_repo, import_repo_bounded, sign_commit,
    verify_mst_integrity_bounded, verify_record_proof_car, CurrentHeadSnapshot, DagCborMstDecoder,
    ImportRepoLimits, MstVerifyLimits, MstWriter, RecordProofLimits, RecordProofOutcome,
    RepositoryPath, SecpCommitSigner, SigningKey, UnsignedCommitData,
};
use neco_cbor::{decode_dag, encode_dag, CborValue};
use neco_cid::{Base, Codec};
use proptest::prelude::*;
use sha2::Digest as _;
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
enum DrislTree {
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
    Bytes(Vec<u8>),
    Link(Vec<u8>),
    Array(Vec<DrislTree>),
    Map(BTreeMap<String, DrislTree>),
}

impl DrislTree {
    fn to_neco_cbor(&self) -> CborValue {
        match self {
            Self::Null => CborValue::Null,
            Self::Bool(b) => CborValue::Bool(*b),
            Self::Int(n) => {
                if *n >= 0 {
                    CborValue::Unsigned(*n as u64)
                } else {
                    CborValue::Negative(*n)
                }
            }
            Self::Text(s) => CborValue::Text(s.clone()),
            Self::Bytes(b) => CborValue::Bytes(b.clone()),
            Self::Link(seed) => {
                let cid_bytes = neco_cid::Cid::compute(Codec::DagCbor, seed)
                    .unwrap()
                    .to_bytes();
                let mut tagged = Vec::with_capacity(cid_bytes.len() + 1);
                tagged.push(0);
                tagged.extend_from_slice(&cid_bytes);
                CborValue::Tag(42, Box::new(CborValue::Bytes(tagged)))
            }
            Self::Array(items) => CborValue::Array(items.iter().map(Self::to_neco_cbor).collect()),
            Self::Map(entries) => CborValue::Map(
                entries
                    .iter()
                    .map(|(k, v)| (CborValue::Text(k.clone()), v.to_neco_cbor()))
                    .collect(),
            ),
        }
    }

    fn to_ref_ipld(&self) -> Ipld {
        match self {
            Self::Null => Ipld::Null,
            Self::Bool(b) => Ipld::Bool(*b),
            Self::Int(n) => Ipld::Integer(i128::from(*n)),
            Self::Text(s) => Ipld::String(s.clone()),
            Self::Bytes(b) => Ipld::Bytes(b.clone()),
            Self::Link(seed) => {
                let digest = sha2::Sha256::digest(seed);
                let mh = cid::multihash::Multihash::<64>::wrap(0x12, &digest).unwrap();
                Ipld::Link(cid::Cid::new_v1(0x71, mh))
            }
            Self::Array(items) => Ipld::List(items.iter().map(Self::to_ref_ipld).collect()),
            Self::Map(entries) => Ipld::Map(
                entries
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_ref_ipld()))
                    .collect(),
            ),
        }
    }
}

fn drisl_tree_strategy() -> impl Strategy<Value = DrislTree> {
    let leaf = prop_oneof![
        Just(DrislTree::Null),
        any::<bool>().prop_map(DrislTree::Bool),
        prop_oneof![
            Just(0i64),
            Just(1i64),
            Just(-1i64),
            Just(23i64),
            Just(24i64),
            Just(-24i64),
            Just(-25i64),
            Just(i64::MIN),
            Just(i64::MAX),
            any::<i64>(),
        ]
        .prop_map(DrislTree::Int),
        "[a-zA-Z0-9_\\- ]{0,24}".prop_map(DrislTree::Text),
        prop::collection::vec(any::<u8>(), 0..32).prop_map(DrislTree::Bytes),
        prop::collection::vec(any::<u8>(), 1..32).prop_map(DrislTree::Link),
    ];
    leaf.prop_recursive(3, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(DrislTree::Array),
            prop::collection::btree_map("[a-zA-Z0-9_]{0,12}", inner, 0..6).prop_map(DrislTree::Map),
        ]
    })
}

fn proof_limits() -> RecordProofLimits {
    RecordProofLimits {
        max_total_bytes: 1024 * 1024,
        max_block_count: 1024,
        max_block_bytes: 256 * 1024,
        max_depth: 64,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn cid_v1_sha256_matches_reference_cid_crate(
        payload in prop::collection::vec(any::<u8>(), 0..1024),
        is_raw in any::<bool>(),
    ) {
        let neco_codec = if is_raw { Codec::Raw } else { Codec::DagCbor };
        let ref_codec: u64 = if is_raw { 0x55 } else { 0x71 };

        let neco_cid = neco_cid::Cid::compute(neco_codec, &payload).unwrap();
        let digest = sha2::Sha256::digest(&payload);
        let mh = cid::multihash::Multihash::<64>::wrap(0x12, &digest).unwrap();
        let ref_cid = cid::Cid::new_v1(ref_codec, mh);

        prop_assert_eq!(neco_cid.to_bytes(), ref_cid.to_bytes());
        prop_assert_eq!(neco_cid.to_multibase(Base::Base32Lower), ref_cid.to_string());

        let reparsed_neco = neco_cid::Cid::from_multibase(&ref_cid.to_string()).unwrap();
        prop_assert_eq!(reparsed_neco.to_bytes(), ref_cid.to_bytes());
        let reparsed_ref: cid::Cid = neco_cid.to_multibase(Base::Base32Lower).parse().unwrap();
        prop_assert_eq!(reparsed_ref.to_bytes(), neco_cid.to_bytes());
    }

    #[test]
    fn dag_cbor_and_drisl_match_serde_ipld_dagcbor_byte_for_byte(
        tree in drisl_tree_strategy(),
    ) {
        let neco_value = tree.to_neco_cbor();
        let ref_value = tree.to_ref_ipld();

        let neco_bytes = encode_dag(&neco_value).unwrap();
        let ref_bytes = serde_ipld_dagcbor::to_vec(&ref_value).unwrap();
        prop_assert_eq!(neco_bytes.as_slice(), ref_bytes.as_slice());

        let neco_decoded = decode_dag(&ref_bytes).unwrap();
        prop_assert_eq!(encode_dag(&neco_decoded).unwrap(), ref_bytes.as_slice());

        let ref_decoded: Ipld = serde_ipld_dagcbor::from_slice(&neco_bytes).unwrap();
        prop_assert_eq!(ref_decoded, ref_value);

        let drisl_decoded = decode_drisl(&neco_bytes).unwrap();
        prop_assert!(drisl_decoded.to_normalized_json().is_ok());
    }

    #[test]
    fn mst_permutation_invariance_car_roundtrip_and_record_proof(
        entries in prop::collection::btree_map("[a-z]{1,8}", prop::collection::vec(any::<u8>(), 1..32), 1..16),
    ) {
        let pairs: Vec<(RepositoryPath, Cid, Vec<u8>)> = entries
            .into_iter()
            .map(|(rkey, seed)| {
                let record_bytes = encode_dag(&CborValue::Map(vec![
                    (CborValue::Text("$type".into()), CborValue::Text("app.bsky.feed.post".into())),
                    (CborValue::Text("text".into()), CborValue::Text(format!("post-{rkey}"))),
                    (CborValue::Text("seed".into()), CborValue::Bytes(seed)),
                ]))
                .unwrap();
                let cid_text = neco_cid::Cid::compute(Codec::DagCbor, &record_bytes)
                    .unwrap()
                    .to_multibase(Base::Base32Lower);
                let path = RepositoryPath::parse(&format!("app.bsky.feed.post/{rkey}")).unwrap();
                (path, Cid::new(cid_text).unwrap(), record_bytes)
            })
            .collect();

        let mut store_fwd = MemoryBlockStore::new();
        let mut root_fwd = None;
        for (path, cid, bytes) in &pairs {
            store_fwd.write_block(cid.clone(), bytes.clone()).unwrap();
            let mut writer = MstWriter::new(&mut store_fwd);
            root_fwd = Some(writer.insert(root_fwd.as_ref(), path.as_str(), cid.clone()).unwrap());
        }

        let mut store_rev = MemoryBlockStore::new();
        let mut root_rev = None;
        for (path, cid, bytes) in pairs.iter().rev() {
            store_rev.write_block(cid.clone(), bytes.clone()).unwrap();
            let mut writer = MstWriter::new(&mut store_rev);
            root_rev = Some(writer.insert(root_rev.as_ref(), path.as_str(), cid.clone()).unwrap());
        }
        prop_assert_eq!(root_fwd.as_ref(), root_rev.as_ref());

        let mst_root = root_fwd.unwrap();
        verify_mst_integrity_bounded(
            &store_fwd,
            &DagCborMstDecoder,
            &mst_root,
            MstVerifyLimits::default(),
        )
        .unwrap();

        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let unsigned = UnsignedCommitData::new(
            did.to_owned(),
            "3jzfcijpj2z2a".to_owned(),
            mst_root,
            None,
        )
        .unwrap();
        let signer = SecpCommitSigner::new(neco_secp::SecretKey::from_bytes([0x23; 32]).unwrap());
        let (_signed, commit_cid) = sign_commit(&signer, &unsigned, &mut store_fwd).unwrap();

        let car_bytes = export_repo(&store_fwd, &commit_cid).unwrap();
        let decoded_envelope = decode_car(
            &car_bytes,
            CarLimits {
                max_bytes: 1024 * 1024,
                max_blocks: 1024,
                max_block_bytes: 256 * 1024,
            },
        )
        .unwrap();
        prop_assert_eq!(decoded_envelope.version, 1);
        prop_assert_eq!(decoded_envelope.roots.len(), 1);

        let (_imported_store, _imported_commit, imported_root) =
            import_repo_bounded(&car_bytes, ImportRepoLimits::default()).unwrap();
        prop_assert_eq!(imported_root, commit_cid.clone());

        let snapshot = CurrentHeadSnapshot::verify(&store_fwd, did, commit_cid, "gen-1").unwrap();
        let (first_path, first_cid, _) = &pairs[0];
        let limits = proof_limits();
        let (proof_car, outcome) =
            build_record_proof_car(&store_fwd, &snapshot, first_path.as_str(), limits).unwrap();
        prop_assert_eq!(outcome.clone(), RecordProofOutcome::Inclusion(first_cid.clone()));
        verify_record_proof_car(
            &proof_car,
            &snapshot,
            &snapshot,
            first_path.as_str(),
            RecordProofOutcome::Inclusion(first_cid.clone()),
            &SigningKey::new(
                KeyAlgorithm::Secp256k1,
                &signer.public_key().unwrap().to_sec1_bytes(),
            )
            .unwrap(),
            limits,
        )
        .unwrap();

        if car_bytes.len() > 4 {
            let truncated = &car_bytes[..car_bytes.len() - 3];
            prop_assert!(import_repo_bounded(truncated, ImportRepoLimits::default()).is_err());
        }
    }
}

#[test]
fn non_canonical_and_drisl_forbidden_cbor_vectors_are_rejected() {
    let invalid_vectors: &[(&str, &[u8])] = &[
        ("non_minimal_uint", &[0x18, 0x01]),
        ("indefinite_array", &[0x9f, 0xff]),
        ("indefinite_map", &[0xbf, 0xff]),
        ("float16", &[0xf9, 0x3c, 0x00]),
        (
            "nan_float64",
            &[0xfb, 0x7f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ),
        (
            "neg_zero_float64",
            &[0xfb, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        ),
        (
            "unsorted_map_keys",
            &[0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02],
        ),
        (
            "duplicate_map_keys",
            &[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02],
        ),
        ("non_42_tag", &[0xc0, 0x61, b'a']),
        ("bad_cid_tag_prefix", &[0xd8, 0x2a, 0x42, 0x01, 0x71]),
        ("non_string_map_key", &[0xa1, 0x01, 0x01]),
        ("truncated_map", &[0xa1, 0x61, b'a']),
        ("trailing_bytes", &[0x01, 0x02]),
    ];
    for (name, bytes) in invalid_vectors {
        assert!(
            decode_drisl(bytes).is_err(),
            "decode_drisl must reject {name}"
        );
        assert!(decode_dag(bytes).is_err(), "decode_dag must reject {name}");
    }
}
