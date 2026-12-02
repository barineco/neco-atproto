use neco_atproto_generator::{
    build_product, closure, input, preset,
    signature_exchange::{self, ProductSignature},
    solve,
};
use necoherence::{
    semantic_exchange as wire, signature_admission as admission, type_signatures::*,
};
use serde_json::Value;
use std::{
    env,
    path::{Path, PathBuf},
    sync::OnceLock,
};

fn roots() -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../inputs");
    let source = env::var_os("ATPROTO_LEXICON_SOURCE")
        .map(PathBuf::from)
        .unwrap_or_else(|| base.join("lexicon"));
    let protocol = env::var_os("ATPROTO_PROTOCOL_SOURCE")
        .map(PathBuf::from)
        .unwrap_or_else(|| base.join("protocol"));
    let permission = env::var_os("ATPROTO_PERMISSION_SOURCE")
        .map(PathBuf::from)
        .unwrap_or_else(|| base.join("permission"));
    let profile = env::var_os("ATPROTO_PROFILE_SOURCE")
        .map(PathBuf::from)
        .unwrap_or_else(preset::default_root);
    (source, protocol, permission, profile)
}
fn build() -> ProductSignature {
    let (source, protocol, permission, profile_root) = roots();
    let verified = input::verify(&source, &protocol, &permission).unwrap();
    let closure = closure::closure(&verified).unwrap();
    let profile = preset::load(&profile_root).unwrap();
    build_product(
        &verified,
        &closure,
        &signature_exchange::declaration_path(),
        &profile,
    )
    .unwrap()
}
fn product() -> &'static ProductSignature {
    static PRODUCT: OnceLock<ProductSignature> = OnceLock::new();
    PRODUCT.get_or_init(build)
}
#[test]
#[ignore = "requires versioned source roots and upstream supplier"]
fn product_preserves_primary_definitions_groups_and_explicit_entrypoints() {
    let product = product();
    let (_, _, permission, _) = roots();
    let manifest = input::verify_product_manifest(&permission).unwrap();
    assert_eq!(
        product.signature_library.identity,
        manifest["identity_rules"]["product_library_identity"]
    );
    assert_eq!(
        product.signature_library.revision,
        manifest["identity_rules"]["product_revision"]
    );
    let xrpc = input::inherited_source(&manifest, "product-xrpc").unwrap();
    assert!(product.signature_library.sources.contains(&xrpc));
    assert!(product
        .signature_library
        .sources
        .iter()
        .any(|source| source.path == "codegen/generator/declarations/sdk-selection.json"));
    assert_eq!(
        product.source_manifest["resolved_sources"]
            .as_array()
            .unwrap()
            .len(),
        product.signature_library.sources.len()
    );
    let count = |key: &str| product.counts[key].as_u64().unwrap();
    assert_eq!(count("product_documents"), count("closure_documents") + 1);
    assert_eq!(count("group_members"), count("primary_definitions"));
    assert_eq!(count("entrypoints"), count("primary_definitions"));
    assert!(product
        .adapter_library
        .operations
        .iter()
        .all(|o| o.external_outcomes.is_empty()));
    for entry in &product.exchange.entrypoints {
        let declaration = product
            .adapter_library
            .definitions
            .iter()
            .find(|d| d.identity == entry.definition)
            .unwrap();
        assert_eq!(
            declaration.semantic_status,
            neco_atproto_adapter::AtSemanticStatus::Accepted
        );
        assert_ne!(declaration.kind, "permission-set");
    }
    let error = product
        .signature_library
        .definitions
        .iter()
        .find(|d| d.id == "neco.atproto.xrpc#errorBody")
        .unwrap();
    assert_eq!(
        error.shape,
        SignatureDefinitionShape::Value("neco.atproto.xrpc#errorBody@/defs/errorBody".into())
    );
    product
        .adapter_library
        .validate(&product.signature_library)
        .unwrap();
}
#[test]
#[ignore = "requires versioned source roots and upstream supplier"]
fn adapter_auth_preserves_sdk_selection_auth() {
    use neco_atproto_adapter::AuthStatus;
    let product = product();
    let selection: Value =
        serde_json::from_slice(include_bytes!("../declarations/sdk-selection.json")).unwrap();
    let declared: Vec<(String, &Value)> = selection["operations"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(index, row)| (format!("/operations/{index}/auth"), row))
        .chain([("/subscription/auth".to_owned(), &selection["subscription"])])
        .collect();
    let adapter = &product.adapter_library;
    assert_eq!(
        adapter.operations.len() + adapter.subscriptions.len(),
        declared.len()
    );
    for (locator, row) in declared {
        let identity = row["identity"].as_str().unwrap();
        let auth = row["auth"].as_str().unwrap();
        let basis = adapter
            .operations
            .iter()
            .find(|o| o.identity == identity)
            .map(|o| &o.auth_basis)
            .or_else(|| {
                adapter
                    .subscriptions
                    .iter()
                    .find(|o| o.identity == identity)
                    .map(|o| &o.auth_basis)
            })
            .unwrap_or_else(|| panic!("{identity}"));
        let expected = match auth {
            "none" => AuthStatus::None,
            "optional-access" => AuthStatus::Optional,
            "access" | "refresh" | "service" | "delegated-service" => AuthStatus::Required,
            other => panic!("{identity}: {other}"),
        };
        assert_eq!(basis.status, expected, "{identity}");
        assert_eq!(basis.evidence, format!("auth {auth}"));
        assert_eq!(basis.origins.len(), 1);
        assert_eq!(
            basis.origins[0].source.path,
            "codegen/generator/declarations/sdk-selection.json"
        );
        assert_eq!(basis.origins[0].locator, [locator]);
    }
}
#[test]
#[ignore = "requires versioned source roots and upstream supplier"]
fn product_builds_have_identical_canonical_bytes_and_roundtrip_admission() {
    let first = product();
    let second = build();
    assert_eq!(
        first.signature_bytes().unwrap(),
        second.signature_bytes().unwrap()
    );
    assert_eq!(
        first.adapter_bytes().unwrap(),
        second.adapter_bytes().unwrap()
    );
    assert_eq!(first.basis_bytes().unwrap(), second.basis_bytes().unwrap());
    assert_eq!(
        first.exchange_bytes().unwrap(),
        second.exchange_bytes().unwrap()
    );
    let bytes = first.exchange_bytes().unwrap();
    let decoded = wire::decode_signature_generation(std::str::from_utf8(&bytes).unwrap()).unwrap();
    assert_eq!(decoded, first.exchange);
    assert_eq!(
        first.basis,
        admission::signature_basis(
            &first.signature_library,
            first.exchange.composition.as_ref(),
            &first.exchange.entrypoints
        )
        .unwrap()
    );
    admission::admit_signature_generation(&first.expected_basis(), decoded).unwrap();
    let adapter = neco_atproto_adapter::AtAdapterLibrary::decode(
        &first.adapter_bytes().unwrap(),
        &first.signature_library,
    )
    .unwrap();
    assert_eq!(adapter, first.adapter_library);
}
#[test]
#[ignore = "requires versioned source roots"]
fn solver_s1_to_s5_preserve_classifications_and_handle_to_cid_counterexample() {
    let result = std::thread::Builder::new()
        .name("signature-composition-test".into())
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            solve::solve(
                product(),
                &Path::new(env!("CARGO_MANIFEST_DIR")).join("declarations/solver.json"),
            )
            .unwrap()
        })
        .unwrap()
        .join()
        .unwrap();
    for (name, classification) in [
        ("S1", "Solved"),
        ("S2", "Unreachable"),
        ("S3", "Unreachable"),
        ("S4", "Ambiguous"),
        ("S5", "Incomplete"),
    ] {
        assert_eq!(
            result["observed"][name]["classification"], classification,
            "{name}"
        );
        assert_eq!(result["observed"][name]["admission"], "accepted");
    }
    assert_eq!(
        result["observed"]["S1"]["problem"]["bounds"]["max_sample_length"],
        "59"
    );
    assert!(result["observed"]["S5"]["witness"]["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|obligation| obligation.as_str().unwrap().contains("StateBoundExhausted")));
    let connections = result["observed"]["S2"]["connection_failures"]
        .as_array()
        .unwrap();
    assert!(connections.iter().any(|c| c["source"] == "session.handle"
        && c["target"] == "get.cid"
        && c["source_format"] == "handle"
        && c["target_format"] == "cid"));
    let composition = &result["observed"]["S1"]["composition"];
    assert_eq!(
        composition["problem"]["signatures"][0]["form"]["value"],
        "com.atproto.server.createSession"
    );
    let encoded = serde_json::to_string(composition).unwrap();
    for legacy in ["\"type_ref\"", "\"definition_name\"", "\"document_id\""] {
        assert!(!encoded.contains(legacy), "{legacy}");
    }
    let basis: &Value = &composition["problem"]["basis"];
    assert!(basis["graph_sha256"].is_string());
    assert!(basis["provenance_sha256"].is_string());
}
