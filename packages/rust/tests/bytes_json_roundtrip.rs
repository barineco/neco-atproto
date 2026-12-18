// SPDX-FileCopyrightText: 2026 barineco
// SPDX-License-Identifier: MIT

use neco_atproto::adapter;
use neco_atproto::lexicon::{
    com_atproto_sync_subscribeRepos__defs_main_message_schema,
    com_atproto_sync_subscribeRepos__defs_main_message_schema__variant_com_atproto_sync_subscribeRepos_info,
    com_atproto_sync_subscribeRepos__defs_main_message_schema__variant_com_atproto_sync_subscribeRepos_sync,
};
use neco_atproto::stream::{decode_frame, decode_message, StreamMessage};
use neco_atproto::{initialize_lexicon, DrislValue};
use necoherence::exact_json::JsonValue;
use necoherence::semantic_codegen_runtime::{
    self as rt, base64_decode, base64_encode, Bytes, BytesCodecCondition, BytesCodecFailure,
};
use necoherence::semantic_types::{BytesAlphabet, BytesPolicy, ProfileRef};
use std::error::Error;

fn atproto_bytes_policy() -> BytesPolicy {
    BytesPolicy {
        reference: ProfileRef {
            identity: "atproto-data-model".to_owned(),
            revision: "1".to_owned(),
            content_digest: "fd9932c6520dec75975131d25ad0d5624c4f8979e035ee15eee9381008c95af2"
                .to_owned(),
        },
        padding_optional: true,
        alphabet: BytesAlphabet::Standard,
        strict_pad_bits: true,
        wrapper: Some("binary".to_owned()),
    }
}

fn reference_standard_unpadded_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(*chunk.first().unwrap_or(&0));
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let acc = (b0 << 16) | (b1 << 8) | b2;
        for shift in [18, 12, 6, 0].into_iter().take(chunk.len() + 1) {
            if let Some(&ch) = TABLE.get(((acc >> shift) & 63) as usize) {
                out.push(char::from(ch));
            }
        }
    }
    out
}

fn deterministic_inputs() -> Vec<Vec<u8>> {
    let mut lengths: Vec<usize> = (0..=64).collect();
    lengths.extend([192, 193, 256]);
    let mut cases = Vec::with_capacity(lengths.len() * 3);
    for len in lengths {
        cases.push(vec![0x00u8; len]);
        cases.push(vec![0xffu8; len]);
        cases.push((0..len).map(|i| (i % 256) as u8).collect());
    }
    cases
}

fn cbor_bytes_header(len: usize) -> Vec<u8> {
    if len <= 23 {
        vec![0x40 + len as u8]
    } else if len <= 255 {
        vec![0x58, len as u8]
    } else {
        let mut out = vec![0x59];
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out
    }
}

fn cbor_text(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = if bytes.len() <= 23 {
        vec![0x60 + bytes.len() as u8]
    } else {
        vec![0x78, bytes.len() as u8]
    };
    out.extend_from_slice(bytes);
    out
}

fn build_sync_frame(blocks: &[u8]) -> Vec<u8> {
    let mut header = vec![0xa2];
    header.extend(cbor_text("t"));
    header.extend(cbor_text("#sync"));
    header.extend(cbor_text("op"));
    header.push(0x01);

    let mut payload = vec![0xa5];
    payload.extend(cbor_text("did"));
    payload.extend(cbor_text("did:plc:ewvi7nxzyoun6zhxrhs64oiz"));
    payload.extend(cbor_text("rev"));
    payload.extend(cbor_text("3jzfcijpj2z2a"));
    payload.extend(cbor_text("seq"));
    payload.push(0x01);
    payload.extend(cbor_text("time"));
    payload.extend(cbor_text("2026-10-05T00:00:00.000Z"));
    payload.extend(cbor_text("blocks"));
    payload.extend(cbor_bytes_header(blocks.len()));
    payload.extend_from_slice(blocks);

    let mut frame = header;
    frame.extend(payload);
    frame
}

#[test]
fn deterministic_vectors_and_official_unpadded_form_roundtrip() {
    let policy = atproto_bytes_policy();
    let cx = initialize_lexicon().unwrap();
    let profile = cx.graph().profile();

    for input in deterministic_inputs() {
        let expected = reference_standard_unpadded_encode(&input);
        let encoded = base64_encode(&policy, &input);
        assert_eq!(encoded, expected);
        assert!(!encoded.contains('='));
        assert!(encoded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/'));
        assert_eq!(base64_decode(&policy, &encoded).unwrap(), input);

        let drisl_json = DrislValue::Bytes(&input).to_normalized_json().unwrap();
        assert_eq!(
            drisl_json,
            JsonValue::Obj(vec![(
                "$bytes".to_owned(),
                JsonValue::Str(expected.clone())
            )])
        );

        let encoded_wire = rt::bytes_encode(profile, &Bytes::from(input.clone())).unwrap();
        assert_eq!(
            encoded_wire,
            JsonValue::Obj(vec![(
                "$bytes".to_owned(),
                JsonValue::Str(expected.clone()),
            )])
        );
    }

    let len_192 = base64_encode(&policy, &[0xabu8; 192]);
    assert_eq!(len_192.len(), 256);
    assert_eq!(base64_decode(&policy, &len_192).unwrap(), vec![0xabu8; 192]);

    let len_193_unpadded = base64_encode(&policy, &[0xabu8; 193]);
    assert_eq!(len_193_unpadded.len(), 258);
    let len_193_padded = format!("{len_193_unpadded}==");
    assert_eq!(len_193_padded.len(), 260);
    assert_eq!(
        base64_decode(&policy, &len_193_unpadded).unwrap(),
        vec![0xabu8; 193]
    );
    assert_eq!(
        base64_decode(&policy, &len_193_padded).unwrap(),
        vec![0xabu8; 193]
    );

    let len_256 = base64_encode(&policy, &[0xcdu8; 256]);
    assert_eq!(len_256.len(), 342);
    assert_eq!(base64_decode(&policy, &len_256).unwrap(), vec![0xcdu8; 256]);
}

#[test]
fn rfc4648_vectors_and_five_condition_rejections() {
    let policy = atproto_bytes_policy();

    for (raw, padded_rfc) in [
        (&b""[..], ""),
        (&b"f"[..], "Zg=="),
        (&b"fo"[..], "Zm8="),
        (&b"foo"[..], "Zm9v"),
        (&b"foob"[..], "Zm9vYg=="),
        (&b"fooba"[..], "Zm9vYmE="),
        (&b"foobar"[..], "Zm9vYmFy"),
    ] {
        assert_eq!(base64_decode(&policy, padded_rfc).unwrap(), raw);
        let unpadded = base64_encode(&policy, raw);
        assert_eq!(unpadded, padded_rfc.trim_end_matches('='));
        assert_eq!(base64_decode(&policy, &unpadded).unwrap(), raw);
    }

    for accepted in ["AQ", "AQ=="] {
        assert_eq!(base64_decode(&policy, accepted).unwrap(), vec![0x01]);
    }

    for (invalid, expected) in [
        (
            "-_8=",
            BytesCodecCondition::InvalidCharacter {
                offset: 0,
                byte: b'-',
            },
        ),
        (
            "AQ=",
            BytesCodecCondition::PaddingCount {
                expected: 2,
                found: 1,
            },
        ),
        (
            "AQ===",
            BytesCodecCondition::PaddingCount {
                expected: 2,
                found: 3,
            },
        ),
        ("AQ=ID", BytesCodecCondition::PaddingPosition { offset: 2 }),
        ("A", BytesCodecCondition::InvalidLength),
        ("AQIDB", BytesCodecCondition::InvalidLength),
        (
            "=",
            BytesCodecCondition::PaddingCount {
                expected: 0,
                found: 1,
            },
        ),
        (
            "==",
            BytesCodecCondition::PaddingCount {
                expected: 0,
                found: 2,
            },
        ),
        ("AR", BytesCodecCondition::NonZeroPaddingBits { offset: 1 }),
        (
            "AR==",
            BytesCodecCondition::NonZeroPaddingBits { offset: 1 },
        ),
    ] {
        let err = base64_decode(&policy, invalid).unwrap_err();
        assert_eq!(err.condition, expected, "invalid={invalid}");
    }
}

#[test]
fn lexicon_bytes_boundary_enforces_strict_pad_bits_and_stream_normalizes_wire() {
    let cx = initialize_lexicon().unwrap();
    let profile = cx.graph().profile();

    assert_eq!(
        profile.bytes_policy.as_ref().map(|p| (
            p.alphabet,
            p.padding_optional,
            p.strict_pad_bits,
            p.wrapper.as_deref()
        )),
        Some((BytesAlphabet::Standard, true, true, Some("binary")))
    );

    let fresh = Bytes::from(vec![0x01]);
    assert_eq!(
        rt::bytes_encode(profile, &fresh).unwrap(),
        JsonValue::Obj(vec![("$bytes".to_owned(), JsonValue::Str("AQ".to_owned()))])
    );

    let decoded_padded = rt::bytes_decode(
        profile,
        JsonValue::Obj(vec![(
            "$bytes".to_owned(),
            JsonValue::Str("AQ==".to_owned()),
        )]),
    )
    .unwrap();
    assert_eq!(decoded_padded.data, vec![0x01]);
    assert_eq!(decoded_padded.wire.as_deref(), Some("AQ=="));
    assert_eq!(
        rt::bytes_encode(profile, &decoded_padded).unwrap(),
        JsonValue::Obj(vec![(
            "$bytes".to_owned(),
            JsonValue::Str("AQ==".to_owned()),
        )])
    );

    for rejected in ["AR", "AR==", "-_8=", "AQ=", "AQ=ID", "A", "="] {
        let res = rt::bytes_decode(
            profile,
            JsonValue::Obj(vec![(
                "$bytes".to_owned(),
                JsonValue::Str(rejected.to_owned()),
            )]),
        );
        assert!(
            res.is_err(),
            "lexicon rt::bytes_decode must reject {rejected}"
        );
    }

    let sync_msg = StreamMessage::Message {
        variant: "#sync",
        value: com_atproto_sync_subscribeRepos__defs_main_message_schema::com_atproto_sync_subscribeRepos_sync(
            com_atproto_sync_subscribeRepos__defs_main_message_schema__variant_com_atproto_sync_subscribeRepos_sync {
                _type: "com.atproto.sync.subscribeRepos#sync".to_owned(),
                blocks: Bytes {
                    data: vec![0x01],
                    wire: Some("AQ==".to_owned()),
                },
                did: "did:plc:ewvi7nxzyoun6zhxrhs64oiz".to_owned(),
                rev: "3jzfcijpj2z2a".to_owned(),
                seq: 1.into(),
                time: "2026-10-05T00:00:00.000Z".to_owned(),
                extras: Vec::new(),
            },
        ),
        origins: Vec::new(),
        original_type: None,
    };
    let normalized = sync_msg.to_normalized_json(cx).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&normalized).unwrap();
    assert_eq!(
        parsed["value"]["blocks"],
        serde_json::json!({"$bytes": "AQ"})
    );

    let frame_bytes = build_sync_frame(&[0x01, 0x02]);
    let frame = decode_frame(&frame_bytes).unwrap();
    let decoded_msg = decode_message(cx, &frame).unwrap();
    let stream_norm: serde_json::Value =
        serde_json::from_str(&decoded_msg.to_normalized_json(cx).unwrap()).unwrap();
    assert_eq!(
        stream_norm["value"]["blocks"],
        serde_json::json!({"$bytes": "AQI"})
    );

    let adapter::CodecLookup::Codec(codec) =
        adapter::codec("com.atproto.sync.subscribeRepos#sync@/defs/sync").unwrap()
    else {
        panic!("sync codec must exist")
    };
    assert!(codec
        .decode(
            cx,
            r#"{"blocks":{"$bytes":"AR"},"did":"did:plc:ewvi7nxzyoun6zhxrhs64oiz","rev":"3jzfcijpj2z2a","seq":1,"time":"2026-10-05T00:00:00.000Z"}"#
        )
        .is_err());
    let roundtrip = codec
        .decode(
            cx,
            r#"{"blocks":{"$bytes":"AQI"},"did":"did:plc:ewvi7nxzyoun6zhxrhs64oiz","rev":"3jzfcijpj2z2a","seq":1,"time":"2026-10-05T00:00:00.000Z"}"#,
        )
        .unwrap();
    let reencoded = codec.encode(cx, roundtrip).unwrap();
    let reencoded_json: serde_json::Value = serde_json::from_str(&reencoded).unwrap();
    assert_eq!(
        reencoded_json["blocks"],
        serde_json::json!({"$bytes": "AQI"})
    );
}

#[test]
fn stream_to_normalized_json_preserves_bytes_codec_source_and_operand_path() {
    let cx = initialize_lexicon().unwrap();

    for (invalid, expected) in [
        (
            "-_8=",
            BytesCodecCondition::InvalidCharacter {
                offset: 0,
                byte: b'-',
            },
        ),
        (
            "AQ=",
            BytesCodecCondition::PaddingCount {
                expected: 2,
                found: 1,
            },
        ),
        ("AQ=ID", BytesCodecCondition::PaddingPosition { offset: 2 }),
        ("A", BytesCodecCondition::InvalidLength),
        ("AR", BytesCodecCondition::NonZeroPaddingBits { offset: 1 }),
    ] {
        let bytes_obj = JsonValue::Obj(vec![(
            "$bytes".to_owned(),
            JsonValue::Str(invalid.to_owned()),
        )]);
        let msg = StreamMessage::Message {
            variant: "#info",
            value: com_atproto_sync_subscribeRepos__defs_main_message_schema::com_atproto_sync_subscribeRepos_info(
                com_atproto_sync_subscribeRepos__defs_main_message_schema__variant_com_atproto_sync_subscribeRepos_info {
                    _type: "com.atproto.sync.subscribeRepos#info".to_owned(),
                    message: None,
                    name: "FutureInfo".to_owned(),
                    extras: vec![(
                        "items".to_owned(),
                        rt::Nullable::Value(JsonValue::Arr(vec![bytes_obj])),
                    )],
                },
            ),
            origins: Vec::new(),
            original_type: None,
        };
        let err = msg.to_normalized_json(cx).unwrap_err();
        assert_eq!(err.to_string(), "invalid $bytes");
        match &err {
            adapter::AdapterRuntimeFailure::Bytes { operand_path, .. } => {
                assert_eq!(
                    operand_path,
                    &vec!["items".to_owned(), "0".to_owned(), "$bytes".to_owned()]
                );
            }
            other => panic!("expected AdapterRuntimeFailure::Bytes, got {other:?}"),
        }
        let source = err
            .source()
            .and_then(|s| s.downcast_ref::<BytesCodecFailure>())
            .expect("BytesCodecFailure source must be preserved");
        assert_eq!(source.condition, expected, "invalid={invalid}");
    }
}
