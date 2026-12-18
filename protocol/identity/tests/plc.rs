use neco_atproto_core::{Did, Handle};
use neco_atproto_identity::did_key::{encode_did_key, KeyAlgorithm, ParsedDidKey};
use neco_atproto_identity::plc::*;
use neco_atproto_identity::{IdentityFailure, IdentityFailureKind, SourceKind};
use neco_cbor::CborValue;
use neco_sha2::Sha256;
use serde_json::{json, Value};

const DID: &str = "did:plc:ragtjsm2j2vknwkz3zp4oxrd";
const AUDIT_LOG_JSON: &str = r#"[
  {"did":"did:plc:ragtjsm2j2vknwkz3zp4oxrd","operation":{"sig":"DyaPWDItkJnVkN1izINSW-fdjUzP9BkIKlD7SnzD5axfK_870ZZ-1EYcrQLQtP9VkWcp2cdbyIHprjPfeUs8WQ","prev":null,"type":"create","handle":"paul.bsky.social","service":"https://bsky.social","signingKey":"did:key:zQ3shP5TBe1sQfSttXty15FAEHV1DZgcxRZNxvEWnPfLFwLxJ","recoveryKey":"did:key:zQ3shhCGUqDKjStzuDxPkTxN6ujddP4RkEKJJouJGRRkaLGbg"},"cid":"bafyreieibu2mtgsovktnswo6l7dv4i4ztioutzpsy7wsasmbznzqxkpyje","nullified":false,"createdAt":"2022-11-17T00:35:16.391Z"},
  {"did":"did:plc:ragtjsm2j2vknwkz3zp4oxrd","operation":{"sig":"m__rIh2e-b-vpQACuAaFKRVrW2LxidRiBJZn6v62MLBt3p7XbUl5qU8hAfIxtb7VYo_XUwwbvOumL4FN9tKo3g","prev":"bafyreieibu2mtgsovktnswo6l7dv4i4ztioutzpsy7wsasmbznzqxkpyje","type":"plc_operation","services":{"atproto_pds":{"type":"AtprotoPersonalDataServer","endpoint":"https://bsky.social"}},"alsoKnownAs":["at://pfrazee.com"],"rotationKeys":["did:key:zQ3shhCGUqDKjStzuDxPkTxN6ujddP4RkEKJJouJGRRkaLGbg","did:key:zQ3shP5TBe1sQfSttXty15FAEHV1DZgcxRZNxvEWnPfLFwLxJ"],"verificationMethods":{"atproto":"did:key:zQ3shP5TBe1sQfSttXty15FAEHV1DZgcxRZNxvEWnPfLFwLxJ"}},"cid":"bafyreiawashg6n7iopvfmdqnfkkovqgboafproke5wkr6zvoqn3wkq7nbq","nullified":false,"createdAt":"2023-03-07T21:31:46.627Z"}
]"#;

struct Signer {
    key: neco_secp::SecretKey,
    did_key: String,
    calls: std::cell::Cell<usize>,
}
impl Signer {
    fn new(seed: u8) -> Self {
        let key = neco_secp::SecretKey::from_bytes([seed; 32]).unwrap();
        let bytes: [u8; 33] = key.public_key().unwrap().to_sec1_bytes();
        let did_key = encode_did_key(&ParsedDidKey::new(KeyAlgorithm::Secp256k1, &bytes).unwrap());
        Self {
            key,
            did_key,
            calls: std::cell::Cell::new(0),
        }
    }
}
impl PlcSigner for Signer {
    fn did_key(&self) -> &str {
        &self.did_key
    }
    fn sign(&self, digest: &[u8; 32]) -> Result<[u8; 64], IdentityFailure> {
        self.calls.set(self.calls.get() + 1);
        self.key
            .sign_ecdsa_prehash(*digest)
            .map(|s| s.to_bytes())
            .map_err(|e| {
                IdentityFailure::new(
                    IdentityFailureKind::Signature,
                    "test_signer",
                    "supplied secret",
                    "sig",
                    format!("{e:?}"),
                )
            })
    }
}
fn builder(keys: &[&Signer]) -> PlcOperationBuilder {
    let mut builder = PlcOperationBuilder::new()
        .handle(&Handle::new("alice.test").unwrap())
        .pds_endpoint("https://pds.example")
        .verification_method("atproto", keys[0].did_key());
    for key in keys {
        builder = builder.rotation_key(key.did_key());
    }
    builder
}
fn to_serde(v: &necoherence::exact_json::JsonValue) -> Value {
    let text = necoherence::semantic_codegen_runtime::encode_json(v).unwrap();
    serde_json::from_str(&text).unwrap()
}
fn from_serde(v: Value) -> necoherence::exact_json::JsonValue {
    necoherence::exact_json::parse_json_text(&v.to_string()).unwrap()
}
fn entry(did: &str, signed: &SignedPlcOperation, nullified: bool, time: &str) -> Value {
    json!({"did":did,"operation":to_serde(signed.raw()),"cid":signed.cid().as_str(),"nullified":nullified,"createdAt":time})
}
fn verify(did: &str, entries: Value) -> Result<VerifiedPlcState, IdentityFailure> {
    AuditLog::decode(
        Did::new(did).unwrap(),
        &serde_json::to_vec(&entries).unwrap(),
        "supplied directory audit",
    )?
    .verify()
}
fn cid(raw: &Value) -> String {
    fn cbor(v: &Value) -> CborValue {
        match v {
            Value::String(v) => CborValue::Text(v.clone()),
            Value::Null => CborValue::Null,
            Value::Array(v) => CborValue::Array(v.iter().map(cbor).collect()),
            Value::Object(v) => CborValue::Map(
                v.iter()
                    .map(|(k, v)| (CborValue::Text(k.clone()), cbor(v)))
                    .collect(),
            ),
            _ => panic!("operation schema has no other value type"),
        }
    }
    let bytes = neco_cbor::encode_dag(&cbor(raw)).unwrap();
    neco_cid::Cid::compute(neco_cid::Codec::DagCbor, &bytes)
        .expect("CID")
        .to_multibase(neco_cid::Base::Base32Lower)
}
fn cause_chain_contains(failure: &IdentityFailure, condition: &str) -> bool {
    failure.condition().contains(condition)
        || failure
            .cause()
            .is_some_and(|f| cause_chain_contains(f, condition))
}

#[test]
fn real_legacy_genesis_and_modern_update_verify_and_derive() {
    let audit = AuditLog::decode(
        Did::new(DID).unwrap(),
        AUDIT_LOG_JSON.as_bytes(),
        "real legacy input",
    )
    .unwrap();
    assert_eq!(audit.entries().len(), 2);
    assert_eq!(to_serde(audit.entries()[0].operation())["type"], "create");
    let legacy = SignedPlcOperation::decode_genesis(
        audit.entries()[0].operation().clone(),
        "existing legacy genesis",
    )
    .unwrap();
    assert!(neco_atproto_identity::plc_directory::build_post_request(
        "https://directory.example",
        legacy.genesis_did().unwrap(),
        &legacy
    )
    .is_err());
    let state = audit.verify().unwrap();
    assert_eq!(state.did().as_str(), DID);
    assert_eq!(state.cid().as_str(), audit.entries()[1].cid().as_str());
    assert_eq!(state.directory_assumption().timestamps().len(), 2);
    let document = state.document().unwrap();
    assert_eq!(document.id().as_str(), DID);
    assert_eq!(document.claimed_handle().unwrap().as_str(), "pfrazee.com");
    assert_eq!(
        document.pds_endpoint().unwrap(),
        Some("https://bsky.social")
    );
    assert!(document.signing_key().unwrap().is_some());
    assert_eq!(document.source_kind(), SourceKind::Plc);
}

#[test]
fn genesis_and_rotation_use_distinct_signature_authority() {
    let a = Signer::new(7);
    let b = Signer::new(9);
    let unsigned = builder(&[&a]).build_genesis().unwrap();
    let cbor = neco_cbor::decode_dag(unsigned.canonical_bytes()).unwrap();
    assert!(cbor.get("sig").is_none());
    assert_eq!(cbor.get("prev"), Some(&CborValue::Null));
    assert!(unsigned.clone().sign_genesis(&b).is_err());
    assert_eq!(b.calls.get(), 0);
    let genesis = unsigned.sign_genesis(&a).unwrap();
    let previous = VerifiedPlcState::from_genesis(&genesis).unwrap();
    let update = builder(&[&b]).build_update(&previous).unwrap();
    assert!(update.clone().sign_update(&b, &previous).is_err());
    let signed = update.sign_update(&a, &previous).unwrap();
    assert_eq!(to_serde(signed.raw())["rotationKeys"], json!([b.did_key()]));
    assert!(signed.genesis_did().is_none());
    assert_eq!(cid(&to_serde(signed.raw())), signed.cid().as_str());
    let did = previous.did().as_str();
    let state = verify(
        did,
        json!([
            entry(did, &genesis, false, "2024-01-01T00:00:00Z"),
            entry(did, &signed, false, "2024-01-02T00:00:00Z")
        ]),
    )
    .unwrap();
    let tombstone = UnsignedPlcOperation::tombstone(&state)
        .unwrap()
        .sign_update(&b, &state)
        .unwrap();
    let state = verify(
        did,
        json!([
            entry(did, &genesis, false, "2024-01-01T00:00:00Z"),
            entry(did, &signed, false, "2024-01-02T00:00:00Z"),
            entry(did, &tombstone, false, "2024-01-03T00:00:00Z")
        ]),
    )
    .unwrap();
    assert!(state.deactivated());
    assert_eq!(
        state.document().unwrap_err().kind(),
        IdentityFailureKind::DidDeactivated
    );
}

#[test]
fn operation_schema_key_counts_uniqueness_and_size_are_constructed() {
    let keys: Vec<Signer> = (1..=6).map(Signer::new).collect();
    for count in [1, 5, 6] {
        let refs: Vec<&Signer> = keys[..count].iter().collect();
        let result = builder(&refs).build_genesis();
        assert_eq!(result.is_ok(), count <= 5);
    }
    assert!(builder(&[&keys[0], &keys[0]]).build_genesis().is_err());
    let mut raw = to_serde(builder(&[&keys[0]]).build_genesis().unwrap().raw());
    raw["rotationKeys"] = json!([]);
    assert!(UnsignedPlcOperation::new(from_serde(raw), "empty keys").is_err());
    let mut raw = to_serde(builder(&[&keys[0]]).build_genesis().unwrap().raw());
    raw["unknown"] = json!(true);
    assert!(UnsignedPlcOperation::new(from_serde(raw), "unknown field").is_err());
    let mut raw = to_serde(builder(&[&keys[0]]).build_genesis().unwrap().raw());
    raw["alsoKnownAs"] = json!(["a".repeat(7500)]);
    let unsigned = UnsignedPlcOperation::new(from_serde(raw), "oversized").unwrap();
    assert!(unsigned
        .sign_genesis(&keys[0])
        .unwrap_err()
        .condition()
        .contains("7500"));
}

#[test]
fn every_audit_did_and_computed_cid_are_checked() {
    let values: Value = serde_json::from_str(AUDIT_LOG_JSON).unwrap();
    for index in 0..2 {
        let mut changed = values.clone();
        changed[index]["did"] = json!("did:plc:abcdefghijklmnopqrstuvwx");
        let failure = verify(DID, changed).unwrap_err();
        assert!(failure.condition().contains("entry DID"));
        assert_eq!(failure.locator(), format!("entry[{index}]"));
        let mut changed = values.clone();
        changed[index]["cid"] = values[1 - index]["cid"].clone();
        assert!(verify(DID, changed)
            .unwrap_err()
            .condition()
            .contains("different CID"));
    }
    let mut changed = values.clone();
    changed[0]["operation"]["handle"] = json!("changed.example");
    changed[0]["cid"] = json!(cid(&changed[0]["operation"]));
    assert!(verify(DID, changed).is_err());
}

fn fork(recovery_time: &str) -> (String, Value) {
    let high = Signer::new(1);
    let low = Signer::new(2);
    let genesis = builder(&[&high, &low])
        .build_genesis()
        .unwrap()
        .sign_genesis(&high)
        .unwrap();
    let previous = VerifiedPlcState::from_genesis(&genesis).unwrap();
    let did = previous.did().as_str().to_owned();
    let first = builder(&[&low])
        .build_update(&previous)
        .unwrap()
        .sign_update(&low, &previous)
        .unwrap();
    let first_state = verify(
        &did,
        json!([
            entry(&did, &genesis, false, "2024-01-01T00:00:00Z"),
            entry(&did, &first, false, "2024-01-02T00:00:00.001Z")
        ]),
    )
    .unwrap();
    let child = builder(&[&low])
        .build_update(&first_state)
        .unwrap()
        .sign_update(&low, &first_state)
        .unwrap();
    let recovery = builder(&[&high])
        .build_update(&previous)
        .unwrap()
        .sign_update(&high, &previous)
        .unwrap();
    (
        did.clone(),
        json!([
            entry(&did, &genesis, false, "2024-01-01T00:00:00Z"),
            entry(&did, &first, true, "2024-01-02T00:00:00.001Z"),
            entry(&did, &child, true, "2024-01-02T00:00:00.002Z"),
            entry(&did, &recovery, false, recovery_time)
        ]),
    )
}

#[test]
fn nullified_descendants_and_exact_recovery_window_are_verified() {
    for (time, accepted) in [
        ("2024-01-05T00:00:00.000Z", true),
        ("2024-01-05T00:00:00.001Z", true),
        ("2024-01-05T00:00:00.002Z", false),
    ] {
        let (did, values) = fork(time);
        assert_eq!(verify(&did, values).is_ok(), accepted);
    }
    let (did, mut values) = fork("2024-01-03T00:00:00Z");
    values[2]["operation"]["sig"] = values[1]["operation"]["sig"].clone();
    values[2]["cid"] = json!(cid(&values[2]["operation"]));
    let failure = verify(&did, values).unwrap_err();
    assert_eq!(failure.locator(), "entry[2]");
    assert!(cause_chain_contains(&failure, "no rotation authority"));
    let (did, mut values) = fork("2024-01-03T00:00:00Z");
    values[1]["createdAt"] = json!("2024-02-30T00:00:00Z");
    assert!(verify(&did, values).is_err());
}

#[test]
fn noncanonical_signature_encoding_is_rejected_even_with_recomputed_cid() {
    let (did, mut values) = fork("2024-01-03T00:00:00Z");
    let mut sig = values[2]["operation"]["sig"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let index = alphabet
        .iter()
        .position(|b| *b == *sig.last().unwrap())
        .unwrap();
    *sig.last_mut().unwrap() = alphabet[index + 1];
    values[2]["operation"]["sig"] = json!(String::from_utf8(sig).unwrap());
    values[2]["cid"] = json!(cid(&values[2]["operation"]));
    assert!(cause_chain_contains(
        &verify(&did, values).unwrap_err(),
        "strict base64url"
    ));
}

struct P256Signer {
    key: neco_p256::SecretKey,
    did_key: String,
}
impl PlcSigner for P256Signer {
    fn did_key(&self) -> &str {
        &self.did_key
    }
    fn sign(&self, digest: &[u8; 32]) -> Result<[u8; 64], IdentityFailure> {
        self.key
            .sign_ecdsa_prehash(*digest)
            .map(|v| v.to_bytes())
            .map_err(|e| {
                IdentityFailure::new(
                    IdentityFailureKind::Signature,
                    "sign",
                    "P256 test key",
                    "sig",
                    format!("{e:?}"),
                )
            })
    }
}

struct HighSSigner<'a> {
    signer: &'a dyn PlcSigner,
    order: &'a str,
}
impl PlcSigner for HighSSigner<'_> {
    fn did_key(&self) -> &str {
        self.signer.did_key()
    }
    fn sign(&self, digest: &[u8; 32]) -> Result<[u8; 64], IdentityFailure> {
        let mut signature = self.signer.sign(digest)?;
        let order: Vec<u8> = self
            .order
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect();
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let value = i16::from(order[i]) - i16::from(signature[i + 32]) - borrow;
            signature[i + 32] = value.rem_euclid(256) as u8;
            borrow = i16::from(value < 0);
        }
        Ok(signature)
    }
}

#[test]
fn both_curves_require_low_s_and_genesis_matches_signed_bytes() {
    let secp = Signer::new(3);
    let key = neco_p256::SecretKey::from_bytes([3; 32]).unwrap();
    let public = ParsedDidKey::new(
        KeyAlgorithm::P256,
        &key.public_key().unwrap().to_sec1_bytes(),
    )
    .unwrap();
    let p256 = P256Signer {
        key,
        did_key: encode_did_key(&public),
    };
    for (signer, order) in [
        (
            &secp as &dyn PlcSigner,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
        ),
        (
            &p256 as &dyn PlcSigner,
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
        ),
    ] {
        let unsigned = PlcOperationBuilder::new()
            .rotation_key(signer.did_key())
            .build_genesis()
            .unwrap();
        let signed = unsigned.clone().sign_genesis(signer).unwrap();
        let hash = Sha256::digest(signed.canonical_bytes()).expect("SHA-256");
        let expected = format!("did:plc:{}", &neco_cid::base32lower_encode(&hash)[..24]);
        assert_eq!(signed.genesis_did().unwrap().as_str(), expected);
        let failure = unsigned
            .sign_genesis(&HighSSigner { signer, order })
            .unwrap_err();
        assert!(failure.condition().contains("low-S"));
    }
}

#[test]
fn recovery_requires_higher_authority_and_verified_prev_graph() {
    let (did, mut values) = fork("2024-01-03T00:00:00Z");
    let previous = verify(&did, json!([values[0].clone()])).unwrap();
    let low = Signer::new(2);
    let recovery = builder(&[&low])
        .also_known_as("at://recovery.test")
        .build_update(&previous)
        .unwrap()
        .sign_update(&low, &previous)
        .unwrap();
    values[3] = entry(&did, &recovery, false, "2024-01-03T00:00:00Z");
    assert!(verify(&did, values)
        .unwrap_err()
        .condition()
        .contains("higher authority"));
    let (did, mut values) = fork("2024-01-03T00:00:00Z");
    values[2]["operation"]["prev"] = json!(values[3]["cid"].clone());
    values[2]["cid"] = json!(cid(&values[2]["operation"]));
    assert!(verify(&did, values)
        .unwrap_err()
        .condition()
        .contains("earlier verified operation"));
}

fn historical_recovery_entries(
    second_signer: usize,
    second_time: &str,
    final_time: &str,
) -> (String, Value) {
    let high = Signer::new(1);
    let middle = Signer::new(2);
    let low = Signer::new(3);
    let keys = [&high, &middle, &low];
    let genesis = builder(&keys)
        .build_genesis()
        .unwrap()
        .sign_genesis(&high)
        .unwrap();
    let previous = VerifiedPlcState::from_genesis(&genesis).unwrap();
    let did = previous.did().as_str().to_owned();
    let operation = |claim: &str, signer: &Signer| {
        builder(&keys)
            .also_known_as(claim)
            .build_update(&previous)
            .unwrap()
            .sign_update(signer, &previous)
            .unwrap()
    };
    let a = operation("at://a.test", &low);
    let b = operation("at://b.test", keys[second_signer]);
    let recovery = operation("at://r.test", &high);
    (
        did.clone(),
        json!([
            entry(&did, &genesis, false, "2024-01-01T00:00:00Z"),
            entry(&did, &a, true, "2024-01-02T00:00:00.123456789012345678901Z"),
            entry(&did, &b, true, second_time),
            entry(&did, &recovery, false, final_time),
        ]),
    )
}

#[test]
fn historical_recovery_checks_authority_before_later_nullification() {
    let (did, entries) =
        historical_recovery_entries(2, "2024-01-03T00:00:00Z", "2024-01-04T00:00:00Z");
    let failure = verify(&did, entries).unwrap_err();
    assert_eq!(failure.locator(), "entry[2]");
    assert!(failure.condition().contains("higher authority"));
    let (did, entries) =
        historical_recovery_entries(1, "2024-01-04T00:00:00Z", "2024-01-06T00:00:00Z");
    let expected_cid = entries[3]["cid"].as_str().unwrap().to_owned();
    assert_eq!(verify(&did, entries).unwrap().cid().as_str(), expected_cid);
}

#[test]
fn historical_recovery_checks_each_exact_directory_time_window() {
    for (second_time, accepted) in [
        ("2024-01-05T00:00:00.123456789012345678900Z", true),
        ("2024-01-05T00:00:00.123456789012345678901Z", true),
        ("2024-01-05T00:00:00.123456789012345678902Z", false),
    ] {
        let (did, entries) = historical_recovery_entries(1, second_time, "2024-01-06T00:00:00Z");
        assert_eq!(verify(&did, entries).is_ok(), accepted);
    }
    let (did, entries) = historical_recovery_entries(
        1,
        "2024-01-04T00:00:00.123456789012345678901Z",
        "2024-01-07T00:00:00.123456789012345678902Z",
    );
    let failure = verify(&did, entries).unwrap_err();
    assert_eq!(failure.locator(), "entry[3]");
    assert!(failure.condition().contains("72-hour"));
}

#[test]
fn plc_signature_rejection_set() {
    let signer = Signer::new(7);
    let signed = builder(&[&signer])
        .build_genesis()
        .unwrap()
        .sign_genesis(&signer)
        .unwrap();
    let valid_sig = to_serde(signed.raw())["sig"].as_str().unwrap().to_owned();
    assert_eq!(valid_sig.len(), 86);

    let padding = format!("{valid_sig}==");
    let rem_one = valid_sig[..85].to_owned();
    let mut nonzero_trailing = valid_sig.as_bytes().to_vec();
    *nonzero_trailing.last_mut().unwrap() = b'B';
    let nonzero_trailing = String::from_utf8(nonzero_trailing).unwrap();
    let non_url_char = format!("+{}", &valid_sig[1..]);

    for (label, bad_sig) in [
        ("padding", padding),
        ("remainder-1", rem_one),
        ("nonzero-trailing-bits", nonzero_trailing),
        ("non-url-char", non_url_char),
    ] {
        let mut op = to_serde(signed.raw());
        op["sig"] = json!(bad_sig);
        let err = SignedPlcOperation::decode_genesis(from_serde(op), label).unwrap_err();
        assert_eq!(err.kind(), IdentityFailureKind::Signature, "case {label}");
    }
}

#[test]
fn decoded_updates_apply_only_to_their_previous_authority_and_live_state() {
    let a = Signer::new(7);
    let b = Signer::new(9);
    let genesis = builder(&[&a])
        .build_genesis()
        .unwrap()
        .sign_genesis(&a)
        .unwrap();
    let previous = VerifiedPlcState::from_genesis(&genesis).unwrap();
    let unsigned = builder(&[&b]).build_update(&previous).unwrap();
    let update = unsigned.clone().sign_update(&a, &previous).unwrap();
    let decoded =
        SignedPlcOperation::decode_update(update.raw().clone(), &previous, "received update")
            .unwrap();
    let next = previous.apply(&decoded).unwrap();
    assert_eq!(next.did(), previous.did());
    assert_eq!(next.cid(), update.cid());
    assert_eq!(next.rotation_keys(), vec![b.did_key().to_owned()]);
    assert_eq!(
        next.document().unwrap().signing_key().unwrap().unwrap(),
        &neco_atproto_identity::did_key::parse_did_key(b.did_key()).unwrap()
    );
    let mismatch =
        SignedPlcOperation::decode_update(update.raw().clone(), &next, "stale update").unwrap_err();
    assert_eq!(mismatch.kind(), IdentityFailureKind::Plc);
    assert_eq!(mismatch.locator(), "prev");
    assert!(next.apply(&update).is_err());
    let mut outsider = to_serde(update.raw());
    let signature = b
        .sign(&Sha256::digest(unsigned.canonical_bytes()).expect("SHA-256"))
        .unwrap();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut encoded = String::new();
    for chunk in signature.chunks(3) {
        let bits = chunk
            .iter()
            .fold(0u32, |bits, byte| (bits << 8) | u32::from(*byte))
            << (8 * (3 - chunk.len()));
        for index in 0..chunk.len() + 1 {
            encoded.push(alphabet[((bits >> (18 - index * 6)) & 63) as usize] as char);
        }
    }
    outsider["sig"] = json!(encoded);
    let unauthorized =
        SignedPlcOperation::decode_update(from_serde(outsider), &previous, "outsider").unwrap_err();
    assert_eq!(unauthorized.kind(), IdentityFailureKind::Signature);
    let tombstone = UnsignedPlcOperation::tombstone(&previous)
        .unwrap()
        .sign_update(&a, &previous)
        .unwrap();
    let deactivated = previous.apply(&tombstone).unwrap();
    assert!(deactivated.deactivated());
    assert_eq!(
        SignedPlcOperation::decode_update(update.raw().clone(), &deactivated, "after tombstone")
            .unwrap_err()
            .kind(),
        IdentityFailureKind::DidDeactivated
    );
    assert_eq!(
        deactivated.apply(&update).unwrap_err().kind(),
        IdentityFailureKind::DidDeactivated
    );
}
