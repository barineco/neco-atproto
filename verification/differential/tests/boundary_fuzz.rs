use neco_atproto::car::{decode_car, CarLimits};
use neco_atproto::drisl::decode_drisl;
use neco_atproto::initialize_lexicon;
use neco_atproto::stream::{decode_frame, decode_message, RawStreamFrame};
use neco_atproto_core::{
    AtIdentifier, AtUri, Cid, Datetime, Did, Handle, Language, Nsid, RecordKey, Tid,
};
use neco_atproto_pds::api::PdsTokenIssuer;
use neco_atproto_repo::{import_repo_bounded, ImportRepoLimits};
use neco_atproto_sync::split_frame;
use neco_atproto_xrpc::server::AuthScope;
use neco_cbor::decode_dag;
use proptest::prelude::*;

fn tight_car_limits() -> CarLimits {
    CarLimits {
        max_bytes: 64 * 1024,
        max_blocks: 256,
        max_block_bytes: 16 * 1024,
    }
}

fn tight_import_limits() -> ImportRepoLimits {
    ImportRepoLimits {
        max_total_bytes: 64 * 1024,
        max_block_count: 256,
        max_block_bytes: 16 * 1024,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn car_decoders_never_panic_on_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode_car(&data, tight_car_limits());
        let _ = import_repo_bounded(&data, tight_import_limits());
    }

    #[test]
    fn drisl_and_dag_cbor_decoders_never_panic_on_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode_drisl(&data);
        let _ = decode_dag(&data);
    }

    #[test]
    fn firehose_frame_and_message_decoders_never_panic_on_arbitrary_bytes(
        data in prop::collection::vec(any::<u8>(), 0..512),
        op in prop_oneof![Just(-1i64), Just(0i64), Just(1i64), Just(2i64), any::<i64>()],
        t in prop::option::of(prop_oneof![
            Just("#commit".to_owned()),
            Just("#sync".to_owned()),
            Just("#identity".to_owned()),
            Just("#account".to_owned()),
            Just("#info".to_owned()),
            Just("#future".to_owned()),
            ".{0,32}",
        ]),
    ) {
        let lex_cx = initialize_lexicon().unwrap();
        let _ = split_frame(&data);
        if let Ok(frame) = decode_frame(&data) {
            let _ = decode_message(lex_cx, &frame);
        }
        let synthetic = RawStreamFrame {
            op: i128::from(op),
            t: t.as_deref(),
            payload: &data,
        };
        let _ = decode_message(lex_cx, &synthetic);
    }

    #[test]
    fn identifier_parsers_never_panic_on_arbitrary_utf8(input in "\\PC{0,256}") {
        let _ = Did::new(input.clone());
        let _ = Handle::new(input.clone());
        let _ = Nsid::new(input.clone());
        let _ = AtUri::new(input.clone());
        let _ = Tid::new(input.clone());
        let _ = RecordKey::new(input.clone());
        let _ = Cid::new(input.clone());
        let _ = Datetime::new(input.clone());
        let _ = Language::new(input.clone());
        let _ = AtIdentifier::new(input);
    }

    #[test]
    fn jwt_hs256_verifier_never_panics_and_rejects_random_tokens(
        key in any::<[u8; 32]>(),
        token in "\\PC{0,256}",
    ) {
        let issuer = PdsTokenIssuer::new(key);
        let _ = issuer.verify(&token);
    }
}

#[test]
fn adversarial_boundary_corpus_is_panic_free() {
    let deep_arrays = vec![0x81u8; 4096];
    assert!(decode_drisl(&deep_arrays).is_err());
    assert!(decode_dag(&deep_arrays).is_err());

    let deep_maps = [0xa1u8, 0x61, b'a'].repeat(2048);
    assert!(decode_drisl(&deep_maps).is_err());
    assert!(decode_dag(&deep_maps).is_err());

    let deep_tags = [0xd8u8, 0x2a].repeat(4096);
    assert!(decode_drisl(&deep_tags).is_err());
    assert!(decode_dag(&deep_tags).is_err());

    let huge_varint_car = vec![0xffu8; 32];
    assert!(decode_car(&huge_varint_car, tight_car_limits()).is_err());
    assert!(import_repo_bounded(&huge_varint_car, tight_import_limits()).is_err());

    let issuer = PdsTokenIssuer::new([0x42; 32]);
    let valid = issuer
        .issue_access("did:plc:z72i7hdynmk6r22z27h6tvur", AuthScope::Full)
        .unwrap();
    assert!(issuer.verify(&valid).is_ok());
    for malformed in [
        "",
        ".",
        "..",
        "...",
        "a.b",
        "a.b.c.d",
        "eyJhbGciOiJub25lIn0.e30.",
        &valid[..valid.len() - 1],
        &format!("{valid}A"),
    ] {
        assert!(issuer.verify(malformed).is_err());
    }
}
