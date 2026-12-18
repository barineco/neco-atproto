use neco_atproto_adapter::{
    assemble_adapter, content_digest, translate, AdapterInputs, SourceDocument,
};
use neco_atproto_generator::preset;
use necoherence::{
    semantic_exchange as wire, signature_admission as admission, type_signatures::*,
};
use necoherence_generator::renderer::{self, JavaTarget, Target};
use std::sync::Arc;
fn input() -> SourceDocument {
    let bytes = br#"{"lexicon":1,"id":"app.example.auth","description":"permission group","defs":{"main":{"type":"permission-set","title":"Example","permissions":[{"type":"permission","resource":"repo","collection":["app.example.auth.post"],"action":["create"]}]},"text":{"type":"string","default":"source-default"}}}"#.to_vec();
    SourceDocument {
        repository: "example".into(),
        revision: "1".into(),
        path: "auth.json".into(),
        content_digest: content_digest(&bytes),
        expected_identity: "app.example.auth".into(),
        bytes,
    }
}
fn checked_input() -> (
    ExpectedSignatureBasis,
    SignatureGenerationInput,
    neco_atproto_adapter::AtAdapterLibrary,
) {
    let preset = preset::load(&preset::default_root()).unwrap();
    let translation = translate("example", "1", &[input()], preset.profile()).unwrap();
    let entries: Vec<_> = translation
        .entrypoint_candidates
        .iter()
        .filter(|entry| entry.generate_entrypoint)
        .map(|entry| SignatureEntrypoint {
            identity: entry.identity.clone(),
            definition: entry.definition.clone(),
        })
        .collect();
    let (library, adapter) = assemble_adapter(translation, AdapterInputs::default()).unwrap();
    check_library(&library).unwrap();
    admission::check_type_signatures(&library).unwrap();
    let basis = admission::signature_basis(&library, None, &entries).unwrap();
    let expected = ExpectedSignatureBasis {
        basis,
        observations: None,
    };
    let exchange = admission::assemble_signature_generation(library, None, entries).unwrap();
    (expected, exchange, adapter)
}
#[test]
fn renderer_inputs_preserve_permission_marker_profile_and_codec_identity() {
    let (expected, exchange, adapter) = checked_input();
    let profile = preset::load(&preset::default_root()).unwrap();
    assert_eq!(&exchange.signatures.profile, profile.profile());
    assert!(exchange
        .entrypoints
        .iter()
        .all(|entry| entry.definition != "app.example.auth"));
    let signatures = wire::encode_type_signatures(&exchange.signatures).unwrap();
    assert_eq!(
        wire::decode_type_signatures(&signatures).unwrap(),
        *exchange.signatures
    );
    assert_eq!(
        neco_atproto_adapter::AtAdapterLibrary::decode(
            &adapter.encode(&exchange.signatures).unwrap(),
            &exchange.signatures
        )
        .unwrap(),
        adapter
    );
    assert!(
        exchange
            .signatures
            .nodes
            .iter()
            .any(|node| node.id == adapter.permission_sets[0].marker_type
                && node.shape == Shape::Unit)
    );
    let text = wire::encode_signature_generation(&exchange).unwrap();
    let options = renderer::RenderOptions {
        demand: None,
        graph_asset_name: "test.graph.json.gz".into(),
    };
    let rendered =
        renderer::render_signature_exchange(&Target::Rust, &expected, &text, &options).unwrap();
    assert!(rendered.primary_source.contains("pub trait WireValue"));
    assert!(rendered
        .primary_source
        .contains("pub fn decode_with_defaults"));
    assert!(rendered
        .primary_source
        .contains("app.example.auth#text@/defs/text"));
    assert!(!rendered.primary_source.contains("necoherence_tools"));
    assert!(!rendered.primary_source.contains("TYPE_NAMES"));
    assert!(!rendered.compressed_graph.is_empty());
    for target in [
        Target::Python,
        Target::TypeScript {
            runtime_module: "necoherence".into(),
        },
        Target::Java(JavaTarget {
            package_name: "neco.atproto.lexicon".into(),
            class_name: "Lexicon".into(),
        }),
        Target::Gleam,
    ] {
        let out = renderer::render_signature_exchange(&target, &expected, &text, &options).unwrap();
        assert!(!out.primary_source.is_empty(), "{target:?}");
        assert_eq!(
            out.compressed_graph_sha256,
            rendered.compressed_graph_sha256
        );
    }
}
#[test]
fn independent_expected_embedded_and_recomputed_basis_agree() {
    let (expected, exchange, _) = checked_input();
    assert_eq!(expected.basis, exchange.basis);
    assert_eq!(
        expected.basis,
        admission::signature_basis(
            &exchange.signatures,
            exchange.composition.as_ref(),
            &exchange.entrypoints
        )
        .unwrap()
    );
    let bytes = wire::encode_signature_generation(&exchange).unwrap();
    let decoded = wire::decode_signature_generation(&bytes).unwrap();
    assert_eq!(decoded.schema, "ncoh-checked-generation@5");
    admission::admit_signature_generation(&expected, decoded).unwrap();
    let mut reordered = (*exchange.signatures).clone();
    reordered.nodes.reverse();
    assert_eq!(
        expected.basis,
        admission::signature_basis(&reordered, None, &exchange.entrypoints).unwrap()
    );
}
#[test]
fn admission_rejects_individual_embedded_library_and_entrypoint_mutations() {
    let (expected, exchange, _) = checked_input();
    let mut altered = exchange.clone();
    altered.basis.graph_sha256 = "0".repeat(64);
    assert!(admission::admit_signature_generation(&expected, altered).is_err());
    let mut altered = exchange.clone();
    let mut library = (*altered.signatures).clone();
    library.revision = "different".into();
    altered.signatures = Arc::new(library);
    assert!(admission::admit_signature_generation(&expected, altered).is_err());
    let mut altered = exchange.clone();
    altered.entrypoints[0].identity = "different".into();
    assert!(admission::admit_signature_generation(&expected, altered).is_err());
    let mut altered = exchange;
    altered.composition = Some(
        necoherence::exact_json::parse_json_text(r#"{"problem":{},"derivation":{}}"#).unwrap(),
    );
    assert!(admission::admit_signature_generation(&expected, altered).is_err());
}

#[test]
fn demand_subset_materializes_only_closure_and_expands_monotonically() {
    use necoherence_generator::materialization::MaterializationDemand;
    use std::collections::BTreeSet;

    let bytes = br#"{"lexicon":1,"id":"app.example.demand","defs":{"first":{"type":"string"},"second":{"type":"string"}}}"#.to_vec();
    let doc = SourceDocument {
        repository: "example".into(),
        revision: "1".into(),
        path: "demand.json".into(),
        content_digest: content_digest(&bytes),
        expected_identity: "app.example.demand".into(),
        bytes,
    };
    let preset = preset::load(&preset::default_root()).unwrap();
    let translation = translate("example", "1", &[doc], preset.profile()).unwrap();
    let entries: Vec<_> = translation
        .entrypoint_candidates
        .iter()
        .filter(|entry| entry.generate_entrypoint)
        .map(|entry| SignatureEntrypoint {
            identity: entry.identity.clone(),
            definition: entry.definition.clone(),
        })
        .collect();
    let (library, _) = assemble_adapter(translation, AdapterInputs::default()).unwrap();
    let basis = admission::signature_basis(&library, None, &entries).unwrap();
    let expected = ExpectedSignatureBasis {
        basis,
        observations: None,
    };
    let exchange = admission::assemble_signature_generation(library, None, entries).unwrap();
    let text = wire::encode_signature_generation(&exchange).unwrap();

    let small_demand = MaterializationDemand {
        types: BTreeSet::new(),
        definitions: BTreeSet::from(["app.example.demand#first".to_owned()]),
        goals: BTreeSet::new(),
    };
    let expanded_demand = MaterializationDemand {
        types: BTreeSet::new(),
        definitions: BTreeSet::from([
            "app.example.demand#first".to_owned(),
            "app.example.demand#second".to_owned(),
        ]),
        goals: BTreeSet::new(),
    };
    let small = renderer::render_signature_exchange(
        &Target::Python,
        &expected,
        &text,
        &renderer::RenderOptions {
            demand: Some(small_demand),
            graph_asset_name: "demand.graph.json.gz".into(),
        },
    )
    .unwrap();
    let expanded = renderer::render_signature_exchange(
        &Target::Python,
        &expected,
        &text,
        &renderer::RenderOptions {
            demand: Some(expanded_demand),
            graph_asset_name: "demand.graph.json.gz".into(),
        },
    )
    .unwrap();
    assert_eq!(
        small.compressed_graph_sha256,
        expanded.compressed_graph_sha256
    );
    assert_ne!(small.primary_source, expanded.primary_source);
    assert!(small
        .primary_source
        .contains("app.example.demand#first@/defs/first"));
    assert!(!small
        .primary_source
        .contains("\"app.example.demand#second@/defs/second\""));
    assert!(expanded
        .primary_source
        .contains("app.example.demand#first@/defs/first"));
    assert!(expanded
        .primary_source
        .contains("app.example.demand#second@/defs/second"));
}
