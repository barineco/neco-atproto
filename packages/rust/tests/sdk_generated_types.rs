#[path = "fixtures/sdk-consumer/src/lib.rs"]
mod sdk_consumer;

use neco_atproto::{adapter, initialize_adapter, initialize_lexicon, Client};
use necoherence::exact_json::JsonValue;
use std::collections::BTreeSet;

fn roundtrip(type_id: &str, text: &str) -> JsonValue {
    let adapter::CodecLookup::Codec(codec) = adapter::codec(type_id).unwrap() else {
        panic!("codec must exist")
    };
    let context = initialize_lexicon().unwrap();
    let value = codec.decode(context, text).unwrap();
    necoherence::exact_json::parse_json_text(&codec.encode(context, value).unwrap()).unwrap()
}

#[test]
fn sixty_three_source_backed_descriptors_and_native_facades_compile() {
    let library = initialize_adapter().unwrap();
    let client = Client::new().unwrap();
    let policy: BTreeSet<_> = client.policy().identities().collect();
    let descriptors: BTreeSet<_> = library
        .operations
        .iter()
        .map(|operation| operation.identity.as_str())
        .collect();
    assert_eq!(descriptors.len(), 63);
    assert_eq!(descriptors, policy);
    assert_eq!(library.subscriptions.len(), 1);
    assert_eq!(
        library.subscriptions[0].identity,
        "com.atproto.sync.subscribeRepos"
    );
    for operation in &library.operations {
        assert_eq!(operation.source.source.repository, "bluesky-social/atproto");
        assert_eq!(
            operation.source.source.revision,
            "7a857989751ae31518509d69ab7194a922064f3d"
        );
        for identity in [
            &operation.params,
            &operation.input.type_id,
            &operation.output.type_id,
        ] {
            assert!(adapter::type_descriptor(identity).unwrap().is_some());
            assert!(matches!(
                adapter::codec(identity).unwrap(),
                adapter::CodecLookup::Codec(_)
            ));
        }
    }
    for identity in [
        "app.bsky.bookmark.defs#bookmarkView",
        "app.bsky.video.defs#jobStatus",
    ] {
        let value = library
            .values
            .iter()
            .find(|value| match value {
                JsonValue::Obj(members) => members
                    .iter()
                    .any(|(k, v)| k == "identity" && v == &JsonValue::Str(identity.to_owned())),
                _ => false,
            })
            .unwrap();
        let JsonValue::Obj(members) = value else {
            panic!("value must be object");
        };
        let JsonValue::Str(type_id) = members
            .iter()
            .find(|(k, _)| k == "type_id")
            .map(|(_, v)| v)
            .unwrap()
        else {
            panic!("type_id must be string");
        };
        let origins = adapter::origins_for(type_id).unwrap();
        assert!(origins.iter().any(
            |origin| origin.source.repository == "bluesky-social/atproto"
                && origin.source.revision == "877e6293b93b2c32342b2023ab4f0c0e1cce643a"
        ));
    }
    let _generic = neco_atproto::sdk::upload_video;
    let _provider = neco_atproto::sdk::upload_video_bluesky_provider;
    let _job = neco_atproto::sdk::get_job_status;
    let _limits = neco_atproto::sdk::get_upload_limits;
    let _repo = neco_atproto::sdk::get_record;
    let _sync = neco_atproto::sdk::sync_get_record;
}

#[test]
fn json_preservation_union_unknown_absence_null_and_exact_integer() {
    let text = "{\"preferences\":[{\"$type\":\"com.example.preferences\",\"nullable\":null,\"integer\":9007199254740993}],\"future\":null}";
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(
            &necoherence::semantic_codegen_runtime::encode_json(&roundtrip(
                "app.bsky.actor.putPreferences@/defs/main/input/schema",
                text
            ))
            .unwrap()
        )
        .unwrap(),
        serde_json::from_str::<serde_json::Value>(text).unwrap()
    );
    let text = "{\"uri\":\"at://did:plc:issuer/app.bsky.feed.post/abc\",\"value\":{\"$type\":\"com.example.record\",\"nested\":null},\"future\":null}";
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(
            &necoherence::semantic_codegen_runtime::encode_json(&roundtrip(
                "com.atproto.repo.getRecord@/defs/main/output/schema",
                text
            ))
            .unwrap()
        )
        .unwrap(),
        serde_json::from_str::<serde_json::Value>(text).unwrap()
    );
    let typed = neco_atproto::lexicon::app_bsky_actor_getProfile__defs_main_parameters {
        actor: "alice.test".into(),
        extras: vec![(
            "future".into(),
            necoherence::semantic_codegen_runtime::Nullable::Value(JsonValue::Null),
        )],
    };
    let value = Client::new()
        .unwrap()
        .encode_native(
            "app.bsky.actor.getProfile",
            "app.bsky.actor.getProfile@/defs/main/parameters",
            &typed,
        )
        .unwrap();
    let JsonValue::Obj(ref fields) = value else {
        panic!()
    };
    assert!(fields.contains(&("future".into(), JsonValue::Null)));
}

#[test]
fn json_preservation_generated_defaults_and_closed_union_validation() {
    let context = initialize_lexicon().unwrap();
    let adapter::CodecLookup::Codec(codec) =
        adapter::codec("app.bsky.feed.getAuthorFeed@/defs/main/parameters").unwrap()
    else {
        panic!()
    };
    let defaulted = codec
        .decode_with_defaults(context, "{\"actor\":\"alice.test\"}")
        .unwrap();
    assert!(!defaulted.applications().is_empty());
    let encoded = codec.encode(context, defaulted).unwrap();
    let value: serde_json::Value = serde_json::from_str(&encoded).unwrap();
    assert_eq!(value["limit"], 50);
    assert_eq!(value["filter"], "posts_with_replies");
    let adapter::CodecLookup::Codec(codec) =
        adapter::codec("com.atproto.repo.applyWrites@/defs/main/input/schema").unwrap()
    else {
        panic!()
    };
    assert!(codec
        .decode(
            context,
            "{\"repo\":\"alice.test\",\"writes\":[{\"$type\":\"future.write\"}]}"
        )
        .is_err());
}

#[test]
fn materialization_lookup_distinguishes_materialized_not_materialized_and_unknown() {
    use necoherence::semantic_codegen_runtime::MaterializationLookup;

    let context = initialize_lexicon().unwrap();
    let req = adapter::materialization_requirement();
    let manifest = adapter::materialization_manifest();
    assert_eq!(manifest.public_types.len(), 340);
    assert!(matches!(
        adapter::lookup_type(context, "app.bsky.actor.getProfile@/defs/main/parameters").unwrap(),
        MaterializationLookup::Materialized(_)
    ));
    let unmat_id =
        "app.bsky.actor.defs#bskyAppProgressGuide@/defs/bskyAppProgressGuide/properties/guide";
    match adapter::lookup_type(context, unmat_id).unwrap() {
        MaterializationLookup::NotMaterialized(info) => {
            assert_eq!(info.target_ref, unmat_id);
            assert_eq!(
                info.materialized_scope_digest,
                req.materialized_scope_digest
            );
        }
        other => panic!("expected NotMaterialized, got {other:?}"),
    }
    match adapter::lookup_type(context, "com.example.nonexistent@/defs/missing").unwrap() {
        MaterializationLookup::UnknownTarget(info) => {
            assert_eq!(info.target_ref, "com.example.nonexistent@/defs/missing");
        }
        other => panic!("expected UnknownTarget, got {other:?}"),
    }
}

#[test]
fn catalog_resolution_rejects_missing_negative_cyclic_and_malformed_refs() {
    use neco_atproto::goals::resolve_catalog_json;

    let valid = r#"{"schema":"atproto-goal-catalog@3","shared":[{"k":1},{"nested":{"$catalog_ref":0}}],"recipes":[{"item":{"$catalog_ref":1}}]}"#;
    let resolved = resolve_catalog_json(valid).unwrap();
    let JsonValue::Obj(ref root_members) = resolved else {
        panic!("root must be object");
    };
    let JsonValue::Arr(ref recipes) = root_members.iter().find(|(k, _)| k == "recipes").unwrap().1
    else {
        panic!("recipes must be array");
    };
    let JsonValue::Obj(ref r0) = recipes[0] else {
        panic!();
    };
    let JsonValue::Obj(ref item) = r0.iter().find(|(k, _)| k == "item").unwrap().1 else {
        panic!();
    };
    let JsonValue::Obj(ref nested) = item.iter().find(|(k, _)| k == "nested").unwrap().1 else {
        panic!();
    };
    let k = &nested.iter().find(|(k, _)| k == "k").unwrap().1;
    assert_eq!(k, &JsonValue::Int(1u64.into()));

    for invalid in [
        r#"{"schema":"atproto-goal-catalog@3","shared":[],"recipes":[{"$catalog_ref":0}]}"#,
        r#"{"schema":"atproto-goal-catalog@3","shared":[{"a":1}],"recipes":[{"$catalog_ref":1}]}"#,
        r#"{"schema":"atproto-goal-catalog@3","shared":[{"a":1}],"recipes":[{"$catalog_ref":-1}]}"#,
        r#"{"schema":"atproto-goal-catalog@3","shared":[{"$catalog_ref":0}],"recipes":[]}"#,
        r#"{"schema":"atproto-goal-catalog@3","shared":[{"$catalog_ref":1},{"a":1}],"recipes":[]}"#,
        r#"{"schema":"atproto-goal-catalog@3","shared":[{"a":1}],"recipes":[{"$catalog_ref":0,"extra":true}]}"#,
        r#"{"schema":"atproto-goal-catalog@3","shared":[{"a":1}],"recipes":[{"$catalog_ref":"0"}]}"#,
        r#"{"schema":"atproto-goal-catalog@1","shared":[],"recipes":[]}"#,
        "not-json",
    ] {
        assert!(
            resolve_catalog_json(invalid).is_err(),
            "must reject invalid catalog: {invalid}"
        );
    }
}
