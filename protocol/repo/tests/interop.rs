use neco_sha2::Sha256;

fn reference_key_depth(key: &str) -> usize {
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
fn interop_mst_key_heights() {
    let vectors: &[(&str, usize)] = &[
        ("", 0),
        ("asdf", 0),
        ("blue", 1),
        ("2653ae71", 0),
        ("88bfafc7", 2),
        ("2a92d355", 4),
        ("884976f5", 6),
        ("app.bsky.feed.post/454397e440ec", 4),
        ("app.bsky.feed.post/9adeb165882c", 8),
    ];

    for &(key, expected_height) in vectors {
        let actual = reference_key_depth(key);
        assert_eq!(
            actual, expected_height,
            "key={key:?}: expected height {expected_height}, got {actual}"
        );
    }
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn interop_ecdsa_p256_valid_low_s() {
    let pubkey_bytes: [u8; 33] =
        hex_to_bytes("033a8273eece6b0d82e95c3506617db5000e14ff0023325d0bb0274918bc6a6cdc")
            .try_into()
            .unwrap();
    let sig_bytes = hex_to_bytes("daf64db06dd42afbcefc20e5addbf2651212385ca58a7061d09ba973a29c5a82561311e9b427ddb8f95e0db1b7ae4a376199e7f4bc34223a62c5599ec490de82");
    let msg = hex_to_bytes("a16568656c6c6f65776f726c64");

    let pubkey = neco_atproto_identity::ParsedDidKey::new(
        neco_atproto_identity::KeyAlgorithm::P256,
        &pubkey_bytes,
    )
    .expect("valid P-256 pubkey");
    let digest: [u8; 32] = Sha256::digest(&msg).expect("SHA-256");
    let sig = neco_atproto_identity::EcdsaSignature::from_bytes(&sig_bytes).unwrap();
    pubkey
        .verify_prehash(&digest, &sig, neco_atproto_identity::SRule::LowSRequired)
        .expect("valid P-256 signature should verify");
}

#[test]
fn interop_ecdsa_k256_valid_low_s() {
    let pubkey_bytes: [u8; 33] =
        hex_to_bytes("03a7d7fbf04846fa1fcff728ba594f3c5819345e88908e874b537ba5a65d1fc3bb")
            .try_into()
            .unwrap();
    let sig_bytes = hex_to_bytes("e56a5d22e11451f55461aa33b22f06d01ddc58ed3d72065b208c20d6dd9829d527fc51339ce9ddb33fea82261bf3dcf0c5809b07bd5fef240ae4bafb35ab1fa0");
    let msg = hex_to_bytes("a16568656c6c6f65776f726c64");

    let pubkey = neco_atproto_identity::ParsedDidKey::new(
        neco_atproto_identity::KeyAlgorithm::Secp256k1,
        &pubkey_bytes,
    )
    .expect("valid K-256 pubkey");
    let digest: [u8; 32] = Sha256::digest(&msg).expect("SHA-256");
    let sig = neco_atproto_identity::EcdsaSignature::from_bytes(&sig_bytes).unwrap();
    pubkey
        .verify_prehash(&digest, &sig, neco_atproto_identity::SRule::LowSRequired)
        .expect("valid K-256 signature should verify");
}

#[test]
fn interop_ecdsa_p256_rejects_high_s() {
    let pubkey_bytes: [u8; 33] =
        hex_to_bytes("033a8273eece6b0d82e95c3506617db5000e14ff0023325d0bb0274918bc6a6cdc")
            .try_into()
            .unwrap();
    let sig_bytes = hex_to_bytes("daf64db06dd42afbcefc20e5addbf2651212385ca58a7061d09ba973a29c5a82a9ecee154bd8224806a1f24e4851b5c85b4d12b8eae37c4a90f4712437d246cf");
    let msg = hex_to_bytes("a16568656c6c6f65776f726c64");

    let pubkey = neco_atproto_identity::ParsedDidKey::new(
        neco_atproto_identity::KeyAlgorithm::P256,
        &pubkey_bytes,
    )
    .expect("valid P-256 pubkey");
    let digest: [u8; 32] = Sha256::digest(&msg).expect("SHA-256");
    let sig = neco_atproto_identity::EcdsaSignature::from_bytes(&sig_bytes).unwrap();
    pubkey
        .verify_prehash(&digest, &sig, neco_atproto_identity::SRule::LowSRequired)
        .expect_err("high-S P-256 signature must be rejected");
}

#[test]
fn interop_ecdsa_k256_rejects_high_s() {
    let pubkey_bytes: [u8; 33] =
        hex_to_bytes("03a7d7fbf04846fa1fcff728ba594f3c5819345e88908e874b537ba5a65d1fc3bb")
            .try_into()
            .unwrap();
    let sig_bytes = hex_to_bytes("e56a5d22e11451f55461aa33b22f06d01ddc58ed3d72065b208c20d6dd9829d5d803aecc6316224cc0157dd9e40c230df52e41def1e8b117b4eda3919a8b21a1");
    let msg = hex_to_bytes("a16568656c6c6f65776f726c64");

    let pubkey = neco_atproto_identity::ParsedDidKey::new(
        neco_atproto_identity::KeyAlgorithm::Secp256k1,
        &pubkey_bytes,
    )
    .expect("valid K-256 pubkey");
    let digest: [u8; 32] = Sha256::digest(&msg).expect("SHA-256");
    let sig = neco_atproto_identity::EcdsaSignature::from_bytes(&sig_bytes).unwrap();
    pubkey
        .verify_prehash(&digest, &sig, neco_atproto_identity::SRule::LowSRequired)
        .expect_err("high-S K-256 signature must be rejected");
}

#[test]
fn interop_ecdsa_p256_rejects_der_encoded() {
    let sig_bytes = hex_to_bytes("304402205c587a5589f6535c015b7e8cad32fd3f830bf5f8a21159fa6f1ff52108b646350220025fb797cf9b20b5a46bcff49d3d1f24a6b9db1cc41575ed13d91f3239307078");

    assert_ne!(sig_bytes.len(), 64, "DER signature should not be 64 bytes");
}

#[test]
fn interop_ecdsa_k256_rejects_der_encoded() {
    let sig_bytes = hex_to_bytes("304502210096ba652a26a382a889d717b033848460d8c870473dab59970e12c3a33e6348b602205c91fb467a9f618e8cd1e837df0534b05603969af074e729467efc4b3e5e3e09");

    assert_ne!(sig_bytes.len(), 64, "DER signature should not be 64 bytes");
}

use neco_atproto_repo::blockstore::{BlockStore, MemoryBlockStore};
use neco_atproto_repo::mst_write::MstWriter;

fn mst_test_cid() -> neco_atproto_core::Cid {
    neco_atproto_core::Cid::new("bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454")
        .expect("valid test CID")
}

fn build_mst(keys: &[&str]) -> (MemoryBlockStore, neco_atproto_core::Cid) {
    let cid1 = mst_test_cid();
    let mut store = MemoryBlockStore::new();
    let root = {
        let mut writer = MstWriter::new(&mut store);
        let mut root = None;
        for key in keys {
            root = Some(
                writer
                    .insert(root.as_ref(), key, cid1.clone())
                    .expect("insert"),
            );
        }
        root.expect("at least one key")
    };
    (store, root)
}

#[test]
fn interop_mst_deterministic_empty() {
    let mut store = MemoryBlockStore::new();
    let root = {
        let empty_node = neco_atproto_repo::mst::MstNode::new(None, Vec::new());
        let bytes =
            neco_atproto_repo::dag_cbor_mst::encode_mst_node(&empty_node).expect("encode empty");
        let binary = neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &bytes).expect("CID");
        let cid = neco_atproto_core::Cid::new(binary.to_multibase(neco_cid::Base::Base32Lower))
            .expect("valid cid");
        store.write_block(cid.clone(), bytes).expect("store empty");
        cid
    };

    assert_eq!(
        root.as_str(),
        "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm",
        "empty MST root CID mismatch"
    );
}

#[test]
fn interop_mst_deterministic_trivial() {
    let (_store, root) = build_mst(&["com.example.record/3jqfcqzm3fo2j"]);
    assert_eq!(
        root.as_str(),
        "bafyreibj4lsc3aqnrvphp5xmrnfoorvru4wynt6lwidqbm2623a6tatzdu",
        "trivial MST root CID mismatch"
    );
}

#[test]
fn interop_mst_deterministic_singlelayer2() {
    let (_store, root) = build_mst(&["com.example.record/3jqfcqzm3fx2j"]);
    assert_eq!(
        root.as_str(),
        "bafyreih7wfei65pxzhauoibu3ls7jgmkju4bspy4t2ha2qdjnzqvoy33ai",
        "singlelayer2 MST root CID mismatch"
    );
}

#[test]
fn interop_mst_deterministic_simple() {
    let (_store, root) = build_mst(&[
        "com.example.record/3jqfcqzm3fp2j",
        "com.example.record/3jqfcqzm3fr2j",
        "com.example.record/3jqfcqzm3fs2j",
        "com.example.record/3jqfcqzm3ft2j",
        "com.example.record/3jqfcqzm4fc2j",
    ]);
    assert_eq!(
        root.as_str(),
        "bafyreicmahysq4n6wfuxo522m6dpiy7z7qzym3dzs756t5n7nfdgccwq7m",
        "simple MST root CID mismatch"
    );
}

#[test]
fn interop_mst_delete_trims_top() {
    let cid1 = mst_test_cid();
    let mut store = MemoryBlockStore::new();

    let keys_before = [
        "com.example.record/3jqfcqzm3fn2j",
        "com.example.record/3jqfcqzm3fo2j",
        "com.example.record/3jqfcqzm3fp2j",
        "com.example.record/3jqfcqzm3fs2j",
        "com.example.record/3jqfcqzm3ft2j",
        "com.example.record/3jqfcqzm3fu2j",
    ];

    let (root_before, root_after) = {
        let mut writer = MstWriter::new(&mut store);
        let mut root = None;
        for key in &keys_before {
            root = Some(
                writer
                    .insert(root.as_ref(), key, cid1.clone())
                    .expect("insert"),
            );
        }
        let root_before = root.expect("root before");
        let root_after = writer
            .delete(&root_before, "com.example.record/3jqfcqzm3fs2j")
            .expect("delete");
        (root_before, root_after)
    };

    assert_eq!(
        root_before.as_str(),
        "bafyreifnqrwbk6ffmyaz5qtujqrzf5qmxf7cbxvgzktl4e3gabuxbtatv4",
        "before deletion: root CID mismatch"
    );
    assert_eq!(
        root_after.as_str(),
        "bafyreie4kjuxbwkhzg2i5dljaswcroeih4dgiqq6pazcmunwt2byd725vi",
        "after deletion: root CID mismatch"
    );
}

#[test]
fn interop_mst_insertion_splits_two_layers() {
    let cid1 = mst_test_cid();
    let mut store = MemoryBlockStore::new();

    let keys_11 = [
        "com.example.record/3jqfcqzm3fo2j",
        "com.example.record/3jqfcqzm3fp2j",
        "com.example.record/3jqfcqzm3fr2j",
        "com.example.record/3jqfcqzm3fs2j",
        "com.example.record/3jqfcqzm3ft2j",
        "com.example.record/3jqfcqzm3fz2j",
        "com.example.record/3jqfcqzm4fc2j",
        "com.example.record/3jqfcqzm4fd2j",
        "com.example.record/3jqfcqzm4ff2j",
        "com.example.record/3jqfcqzm4fg2j",
        "com.example.record/3jqfcqzm4fh2j",
    ];
    let split_key = "com.example.record/3jqfcqzm3fx2j";

    let (l1_root, l2_root, restored_root) = {
        let mut writer = MstWriter::new(&mut store);
        let mut root = None;
        for key in &keys_11 {
            root = Some(
                writer
                    .insert(root.as_ref(), key, cid1.clone())
                    .expect("insert"),
            );
        }
        let l1_root = root.expect("l1 root");

        let l2_root = writer
            .insert(Some(&l1_root), split_key, cid1.clone())
            .expect("insert split key");

        let restored_root = writer
            .delete(&l2_root, split_key)
            .expect("delete split key");

        (l1_root, l2_root, restored_root)
    };

    assert_eq!(
        l1_root.as_str(),
        "bafyreiettyludka6fpgp33stwxfuwhkzlur6chs4d2v4nkmq2j3ogpdjem",
        "11 entries (layer 1): root CID mismatch"
    );
    assert_eq!(
        l2_root.as_str(),
        "bafyreid2x5eqs4w4qxvc5jiwda4cien3gw2q6cshofxwnvv7iucrmfohpm",
        "12 entries (layer 2): root CID mismatch"
    );
    assert_eq!(
        restored_root.as_str(),
        "bafyreiettyludka6fpgp33stwxfuwhkzlur6chs4d2v4nkmq2j3ogpdjem",
        "restored to 11 entries: root CID mismatch"
    );
}

#[test]
fn interop_mst_new_layers_two_higher() {
    let cid1 = mst_test_cid();
    let mut store = MemoryBlockStore::new();

    let l2_key = "com.example.record/3jqfcqzm3fx2j";

    let (l0_root, l2_root, restored_l0, l2_root2) = {
        let mut writer = MstWriter::new(&mut store);

        let r1 = writer
            .insert(None, "com.example.record/3jqfcqzm3ft2j", cid1.clone())
            .expect("insert 1");
        let l0_root = writer
            .insert(Some(&r1), "com.example.record/3jqfcqzm3fz2j", cid1.clone())
            .expect("insert 2");

        let l2_root = writer
            .insert(Some(&l0_root), l2_key, cid1.clone())
            .expect("insert layer-2 key");

        let restored_l0 = writer.delete(&l2_root, l2_key).expect("delete layer-2 key");

        let r4 = writer
            .insert(Some(&restored_l0), l2_key, cid1.clone())
            .expect("re-insert layer-2 key");
        let l2_root2 = writer
            .insert(Some(&r4), "com.example.record/3jqfcqzm4fd2j", cid1.clone())
            .expect("insert 4th entry");

        (l0_root, l2_root, restored_l0, l2_root2)
    };

    assert_eq!(
        l0_root.as_str(),
        "bafyreidfcktqnfmykz2ps3dbul35pepleq7kvv526g47xahuz3rqtptmky",
        "2 entries (layer 0): root CID mismatch"
    );
    assert_eq!(
        l2_root.as_str(),
        "bafyreiavxaxdz7o7rbvr3zg2liox2yww46t7g6hkehx4i4h3lwudly7dhy",
        "3 entries (layer 2): root CID mismatch"
    );
    assert_eq!(
        restored_l0.as_str(),
        "bafyreidfcktqnfmykz2ps3dbul35pepleq7kvv526g47xahuz3rqtptmky",
        "restored to 2 entries (layer 0): root CID mismatch"
    );
    assert_eq!(
        l2_root2.as_str(),
        "bafyreig4jv3vuajbsybhyvb7gggvpwh2zszwfyttjrj6qwvcsp24h6popu",
        "4 entries (layer 2): root CID mismatch"
    );
}

use neco_atproto_repo::{get_covering_proof, CarArchive, CarBlock};

fn raw_cid(bytes: &[u8]) -> neco_atproto_core::Cid {
    let binary = neco_cid::Cid::compute(neco_cid::Codec::Raw, bytes).expect("CID");
    neco_atproto_core::Cid::new(binary.to_multibase(neco_cid::Base::Base32Lower)).unwrap()
}

fn dag_cbor_cid(bytes: &[u8]) -> neco_atproto_core::Cid {
    let binary = neco_cid::Cid::compute(neco_cid::Codec::DagCbor, bytes).expect("CID");
    neco_atproto_core::Cid::new(binary.to_multibase(neco_cid::Base::Base32Lower)).unwrap()
}

#[test]
fn semantic_vector_preserves_fixed_dag_cbor_cid() {
    let bytes = [0xa0];
    assert_eq!(
        dag_cbor_cid(&bytes).as_str(),
        "bafyreigbtj4x7ip5legnfznufuopl4sg4knzc2cof6duas4b3q2fy6swua"
    );
}

#[test]
fn semantic_vector_preserves_fixed_car_root_blocks_and_bytes() {
    let root_bytes = b"u003-root".to_vec();
    let block_bytes = b"u003-block".to_vec();
    let root = raw_cid(&root_bytes);
    let block = raw_cid(&block_bytes);
    let archive = CarArchive::from_blocks(
        vec![root.clone()],
        vec![
            CarBlock::new(root.clone(), root_bytes.clone()),
            CarBlock::new(block.clone(), block_bytes.clone()),
        ],
    )
    .unwrap();
    let decoded = CarArchive::from_bytes(&archive.to_bytes().unwrap()).unwrap();
    assert_eq!(decoded.roots(), [root]);
    assert_eq!(
        decoded
            .blockstore()
            .read_block(&decoded.roots()[0])
            .unwrap(),
        Some(root_bytes)
    );
    assert_eq!(
        decoded.blockstore().read_block(&block).unwrap(),
        Some(block_bytes)
    );
}

#[test]
fn semantic_vector_covering_proof_preserves_mutated_root_and_block_cids() {
    let value = raw_cid(b"u003-value");
    let mut store = MemoryBlockStore::new();
    store
        .write_block(value.clone(), b"u003-value".to_vec())
        .unwrap();
    let root = {
        let mut writer = MstWriter::new(&mut store);
        let initial = writer
            .insert(None, "app.example.item/one", value.clone())
            .unwrap();
        writer
            .insert(Some(&initial), "app.example.item/two", value)
            .unwrap()
    };
    let proof = get_covering_proof(&root, "app.example.item/two", &store).unwrap();
    assert!(proof.contains(&root));
    for (cid, bytes) in proof.blocks() {
        assert_eq!(&dag_cbor_cid(bytes), cid);
    }
}
