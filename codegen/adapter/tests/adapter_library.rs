mod support;
use neco_atproto_adapter::*;
use necoherence::{
    semantic_types::{Origin, SourceIdentity},
    type_signatures::*,
};
use std::{path::PathBuf, process::Command};

fn document(id: &str, defs: &str) -> SourceDocument {
    let bytes = format!(r#"{{"lexicon":1,"id":"{id}","defs":{defs}}}"#).into_bytes();
    SourceDocument {
        repository: "example/lexicons".into(),
        revision: "revision".into(),
        path: format!("{id}.json"),
        content_digest: content_digest(&bytes),
        expected_identity: id.into(),
        bytes,
    }
}
fn error_body() -> SourceDocument {
    let bytes = include_bytes!("../../declarations/xrpc.json").to_vec();
    SourceDocument {
        repository: "example/declarations".into(),
        revision: "revision".into(),
        path: "xrpc.json".into(),
        content_digest: content_digest(&bytes),
        expected_identity: "neco.atproto.xrpc".into(),
        bytes,
    }
}
fn auth_basis(identity: &str, status: AuthStatus) -> (String, AuthBasis) {
    let document = fixtures()
        .into_iter()
        .find(|document| document.expected_identity == identity)
        .unwrap();
    (
        identity.into(),
        AuthBasis {
            status,
            owner: "operation-owner".into(),
            evidence: "Explicit operation requirement".into(),
            origins: vec![Origin {
                source: SourceIdentity {
                    repository: document.repository,
                    revision: document.revision,
                    path: document.path,
                    content_digest: document.content_digest,
                },
                locator: vec!["/defs/main".into()],
            }],
        },
    )
}
fn inputs() -> AdapterInputs {
    AdapterInputs {
        error_body: Some("neco.atproto.xrpc#errorBody@/defs/errorBody".into()),
        auth_basis: [
            auth_basis("app.example.getPost", AuthStatus::Required),
            auth_basis("app.example.putPost", AuthStatus::Required),
            auth_basis("app.example.events", AuthStatus::None),
        ]
        .into(),
        ..Default::default()
    }
}
fn fixtures() -> Vec<SourceDocument> {
    vec![
        error_body(),
        document(
            "app.example.values",
            r##"{
            "boolean":{"type":"boolean"},"integer":{"type":"integer"},
            "string":{"type":"string","future":{"z":1.00e+2,"a":[true,null]}},"bytes":{"type":"bytes"},
            "link":{"type":"cid-link"},"blob":{"type":"blob","accept":["image/*"],"maxSize":100},
            "object":{"type":"object","properties":{"text":{"type":"string"},"self":{"type":"ref","ref":"#object"},"choice":{"type":"union","refs":["#object"]},"any":{"type":"unknown"}}},
            "array":{"type":"array","items":{"type":"string"}},"token":{"type":"token"}
        }"##,
        ),
        document(
            "app.example.post",
            r#"{"main":{"type":"record","key":"tid","record":{"type":"object","properties":{"text":{"type":"string"}}}}}"#,
        ),
        document(
            "app.example.getPost",
            r#"{"main":{"type":"query","parameters":{"type":"params","properties":{"id":{"type":"string"}}},"output":{"encoding":"application/json","schema":{"type":"object","properties":{}}},"errors":[{"name":"NotFound","description":"Missing"}]}}"#,
        ),
        document(
            "app.example.putPost",
            r#"{"main":{"type":"procedure","input":{"encoding":"application/octet-stream"},"errors":[{"name":"InvalidInput"}]}}"#,
        ),
        document(
            "app.example.events",
            r##"{"main":{"type":"subscription","parameters":{"type":"params","properties":{}},"message":{"schema":{"type":"union","refs":["app.example.values#object"]}},"errors":[{"name":"FutureCursor"}]}}"##,
        ),
        document(
            "app.example.auth",
            r#"{"main":{"type":"permission-set","title":"Access","permissions":[{"type":"permission","resource":"repo","collection":["app.example.post"]},{"type":"permission","resource":"future","data":1.20}]}}"#,
        ),
    ]
}
#[test]
fn adapter_preserves_all_kinds_with_one_primary_declaration_each() {
    let translation = translate("test", "revision", &fixtures(), &support::profile()).unwrap();
    let count = translation.parsed_definitions.len();
    let (library, adapter) = assemble_adapter(translation, inputs()).unwrap();
    assert_eq!(adapter.definitions.len(), count);
    assert_eq!(
        adapter.definitions.len(),
        adapter.values.len()
            + adapter.records.len()
            + adapter.tokens.len()
            + adapter.operations.len()
            + adapter.subscriptions.len()
            + adapter.permission_sets.len()
    );
    assert_eq!(adapter.values.len(), 9);
    assert_eq!(adapter.records.len(), 1);
    assert_eq!(adapter.tokens.len(), 1);
    assert_eq!(adapter.operations.len(), 2);
    assert_eq!(adapter.subscriptions.len(), 1);
    assert_eq!(adapter.permission_sets.len(), 1);
    assert_eq!(adapter.operations[0].kind, OperationKind::Query);
    assert_eq!(adapter.operations[1].kind, OperationKind::Procedure);
    assert_eq!(
        adapter.operations[1].input.encoding.as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(
        adapter.permission_sets[0].permissions[1].status,
        InterpretationStatus::Ignored
    );
    assert_eq!(adapter.unsupported_attributes.len(), 2);
    assert_eq!(
        adapter
            .definitions
            .iter()
            .find(|d| d.identity == "app.example.values#string")
            .unwrap()
            .semantic_status,
        AtSemanticStatus::Pending
    );
    let marker = &adapter.permission_sets[0].marker_type;
    assert!(library
        .nodes
        .iter()
        .any(|n| n.id == *marker && n.shape == Shape::Unit));
    assert!(library
        .definitions
        .iter()
        .any(|d| d.id == "app.example.events"
            && matches!(d.shape, SignatureDefinitionShape::Message(_))));
    for definition in &library.definitions {
        if let SignatureDefinitionShape::Operation(operation) = &definition.shape {
            for outcome in &operation.outcomes {
                if outcome.form == OutcomeForm::DeclaredFailure {
                    assert!(!outcome.value_ports.is_empty());
                    assert_eq!(
                        outcome.value_ports[0].contract.type_id,
                        "neco.atproto.xrpc#errorBody@/defs/errorBody"
                    );
                }
            }
        }
    }
    necoherence::signature_admission::check_type_signatures(&library).unwrap();
}
#[test]
fn adapter_json_roundtrip_and_source_permutation_preserve_exact_values() {
    let mut sources = fixtures();
    let (library, adapter) = assemble_adapter(
        translate("test", "revision", &sources, &support::profile()).unwrap(),
        inputs(),
    )
    .unwrap();
    let encoded = adapter.encode(&library).unwrap();
    assert_eq!(
        AtAdapterLibrary::decode(&encoded, &library).unwrap(),
        adapter
    );
    assert_eq!(
        serde_json::from_slice::<AtAdapterLibrary>(&serde_json::to_vec(&adapter).unwrap()).unwrap(),
        adapter
    );
    sources.reverse();
    let (other_library, other_adapter) = assemble_adapter(
        translate("test", "revision", &sources, &support::profile()).unwrap(),
        inputs(),
    )
    .unwrap();
    assert_eq!(library, other_library);
    assert_eq!(encoded, other_adapter.encode(&other_library).unwrap());
    let mut reordered = adapter.clone();
    reordered.definitions.reverse();
    reordered.values.reverse();
    reordered.sources.reverse();
    assert_eq!(encoded, reordered.encode(&library).unwrap());
}
#[test]
fn duplicate_identity_unresolved_type_kind_origin_and_empty_failure_port_are_rejected() {
    let (library, adapter) = assemble_adapter(
        translate("test", "revision", &fixtures(), &support::profile()).unwrap(),
        inputs(),
    )
    .unwrap();
    let mut broken = adapter.clone();
    broken.definitions.push(broken.definitions[0].clone());
    assert_eq!(
        broken.validate(&library).unwrap_err().condition,
        Condition::DuplicateName
    );
    let mut broken = adapter.clone();
    broken.operations[0].params = "unresolved".into();
    assert_eq!(
        broken.validate(&library).unwrap_err().condition,
        Condition::UnresolvedReference
    );
    let mut broken = adapter.clone();
    broken.definitions[0].kind = "future".into();
    assert_eq!(
        broken.validate(&library).unwrap_err().condition,
        Condition::UnknownType
    );
    let mut broken = adapter.clone();
    broken.definitions[0].source.source.revision = "unresolved".into();
    assert_eq!(
        broken.validate(&library).unwrap_err().condition,
        Condition::SourceIdentity
    );
    let mut broken = adapter.clone();
    broken.definitions[0].source.locator = vec!["/other".into()];
    assert_eq!(
        broken.validate(&library).unwrap_err().condition,
        Condition::SourceIdentity
    );
    let mut broken = adapter.clone();
    broken.values[0].identity = "unresolved".into();
    assert_eq!(
        broken.validate(&library).unwrap_err().condition,
        Condition::UnresolvedReference
    );
    let mut broken = adapter.clone();
    broken.operations[1].input.encoding = Some("application/json".into());
    assert_eq!(
        broken.validate(&library).unwrap_err().condition,
        Condition::TypeContext
    );
    let mut broken = adapter.clone();
    broken.subscriptions[0].params = adapter.operations[0].params.clone();
    assert_eq!(
        broken.validate(&library).unwrap_err().condition,
        Condition::TypeContext
    );
    let mut broken = adapter.clone();
    broken.operations[0].declared_errors.clear();
    assert_eq!(
        broken.validate(&library).unwrap_err().condition,
        Condition::UnresolvedReference
    );
    let mut broken = adapter.clone();
    let value = broken
        .values
        .iter_mut()
        .find(|v| v.kind == "boolean")
        .unwrap();
    value.kind = "integer".into();
    broken
        .definitions
        .iter_mut()
        .find(|d| d.identity == value.identity)
        .unwrap()
        .kind = "integer".into();
    assert_eq!(
        broken.validate(&library).unwrap_err().condition,
        Condition::TypeContext
    );
    let mut broken = library.clone();
    if let SignatureDefinitionShape::Operation(operation) = &mut broken
        .definitions
        .iter_mut()
        .find(|d| d.id == "app.example.getPost")
        .unwrap()
        .shape
    {
        operation
            .outcomes
            .iter_mut()
            .find(|o| o.form == OutcomeForm::DeclaredFailure)
            .unwrap()
            .value_ports
            .clear();
    }
    assert!(adapter.validate(&broken).is_err());
    assert!(assemble_adapter(
        translate("test", "revision", &fixtures(), &support::profile()).unwrap(),
        AdapterInputs::default()
    )
    .is_err());
}
#[test]
fn product_ascii_constraint_uses_the_error_field_type_and_versioned_origin() {
    let mut translation =
        translate("test", "revision", &[error_body()], &support::profile()).unwrap();
    let catalog = decode_external_declarations(include_bytes!(
        "../../declarations/external-conditions.json"
    ))
    .unwrap();
    translation.library.sources.extend(catalog.sources.clone());
    let constraints = load_product_constraints(
        include_bytes!("../../declarations/manifest.json"),
        &translation.library,
    )
    .unwrap();
    assert_eq!(constraints.len(), 1);
    assert_eq!(
        constraints[0].type_id,
        "neco.atproto.xrpc#errorBody@/defs/errorBody/properties/error"
    );
    assert_eq!(constraints[0].condition, "ASCII without whitespace");
    assert_eq!(
        constraints[0].source.locator,
        vec!["section", "Error Responses", "lines", "29", "29"]
    );
    let (library, adapter) = assemble_adapter(
        translation,
        AdapterInputs {
            constraints,
            external: catalog,
            error_body: inputs().error_body,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(adapter.constraints.len(), 1);
    assert_eq!(adapter.external.conditions.len(), 12);
    adapter.validate(&library).unwrap();
}
#[test]
fn adapter_external_outcomes_and_provenance_follow_rooted_bindings() {
    let translation = translate("test", "revision", &fixtures(), &support::profile()).unwrap();
    let source = translation
        .parsed_definitions
        .iter()
        .find(|d| d.id == "app.example.getPost")
        .unwrap()
        .source
        .clone();
    let root = Origin {
        source: source.clone(),
        locator: vec!["/defs/main".into()],
    };
    let external = ExternalDeclarations {
        schema: "atproto-external-conditions@1".into(),
        sources: vec![source.clone()],
        conditions: vec![ExternalConditionSpec {
            id: "header".into(),
            kind: ExternalConditionKind::Header,
            statement: "A request body requires Content-Type".into(),
            specification: Origin {
                source,
                locator: vec![
                    "section".into(),
                    "HTTP headers".into(),
                    "lines".into(),
                    "1".into(),
                    "1".into(),
                ],
            },
            failure_type: "neco.atproto.xrpc#errorBody@/defs/errorBody".into(),
            outcome_id: "external:header".into(),
        }],
        bindings: vec![OperationConditionBinding {
            operation: "app.example.getPost".into(),
            condition_id: "header".into(),
            root: Some(root),
        }],
    };
    let (library, adapter) = assemble_adapter(
        translation,
        AdapterInputs {
            external,
            ..inputs()
        },
    )
    .unwrap();
    assert_eq!(
        adapter.operations[0].external_outcomes,
        vec!["external:header"]
    );
    assert_eq!(
        AtAdapterLibrary::decode(&adapter.encode(&library).unwrap(), &library).unwrap(),
        adapter
    );
    let mut broken = adapter.clone();
    broken.external.bindings[0].root = None;
    assert!(broken.validate(&library).is_err());
    let mut broken = library.clone();
    let origin = broken.provenance.iter_mut().find(|p|matches!(&p.target,AnnotationTarget::Outcome { outcome,.. } if outcome == "external:header")).unwrap();
    origin.origins[0].locator[1] = "Other heading".into();
    assert_eq!(
        adapter.validate(&broken).unwrap_err().condition,
        Condition::SourceIdentity
    );
}

#[test]
fn subscription_type_identity_is_independent_from_provenance_locator() {
    let (library, adapter) = assemble_adapter(
        translate("test", "revision", &fixtures(), &support::profile()).unwrap(),
        inputs(),
    )
    .unwrap();
    for locator in [
        vec![],
        vec!["pointer".into(), "/defs/main".into()],
        vec!["upstream".into(), "subscription".into()],
    ] {
        let mut library = library.clone();
        let mut adapter = adapter.clone();
        let identity = adapter.subscriptions[0].identity.clone();
        adapter.subscriptions[0].source.locator = locator.clone();
        adapter
            .definitions
            .iter_mut()
            .find(|d| d.identity == identity)
            .unwrap()
            .source
            .locator = locator.clone();
        library
            .provenance
            .iter_mut()
            .find(|p| matches!(&p.target,AnnotationTarget::Definition(id) if id == &identity))
            .unwrap()
            .origins[0]
            .locator = locator;
        adapter.validate(&library).unwrap();
        assert_eq!(
            AtAdapterLibrary::decode(&adapter.encode(&library).unwrap(), &library).unwrap(),
            adapter
        );
    }
}

#[test]
#[ignore = "requires CORPUS_MANIFEST, DOCUMENT_POLICY, LEXICON_SOURCE and the historical Git object database"]
fn adapter_corpus_covers_all_primary_definitions_and_permission_sets() {
    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(std::env::var_os("CORPUS_MANIFEST").expect("CORPUS_MANIFEST")).unwrap(),
    )
    .unwrap();
    let policy_bytes =
        std::fs::read(std::env::var_os("DOCUMENT_POLICY").expect("DOCUMENT_POLICY")).unwrap();
    let policy = TranslationPolicy::decode(&policy_bytes).unwrap();
    let specification_source = policy
        .entries()
        .iter()
        .flat_map(|entry| &entry.evidence)
        .find(|evidence| evidence.source.path.ends_with("/specs/lexicon/en.mdx"))
        .expect("Lexicon specification evidence")
        .source
        .clone();
    let specification_bytes =
        std::fs::read(std::env::var_os("LEXICON_SOURCE").expect("LEXICON_SOURCE")).unwrap();
    let policy = TranslationPolicy::decode_with_evidence(
        &policy_bytes,
        &[PolicyEvidenceDocument {
            source: specification_source,
            bytes: specification_bytes,
        }],
    )
    .unwrap();
    let library_identity = manifest["library_identity"].as_str().unwrap();
    let repository = std::env::var_os("CORPUS_REPOSITORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."));
    let commit = manifest["source_commit"].as_str().unwrap();
    let mut sources = Vec::new();
    for row in manifest["files"].as_array().unwrap() {
        let path = row["vendored_path"].as_str().unwrap();
        let output = Command::new("git")
            .arg("-C")
            .arg(&repository)
            .args(["show", &format!("{commit}:{path}")])
            .output()
            .unwrap();
        assert!(output.status.success());
        sources.push(SourceDocument {
            repository: row["repository"].as_str().unwrap().into(),
            revision: row["revision"].as_str().unwrap().into(),
            path: row["path"].as_str().unwrap().into(),
            content_digest: row["sha256"].as_str().unwrap().into(),
            expected_identity: row["id"].as_str().unwrap().into(),
            bytes: output.stdout,
        });
    }
    sources.push(error_body());
    let (library, adapter) = assemble_adapter(
        translate_with_policy(
            library_identity,
            commit,
            &sources,
            &support::profile(),
            &policy,
        )
        .unwrap(),
        inputs(),
    )
    .unwrap();
    assert_eq!(
        adapter
            .definitions
            .iter()
            .filter(|d| !d.identity.starts_with("neco.atproto.xrpc"))
            .count(),
        773
    );
    assert_eq!(library.groups.len() - 1, 359);
    assert_eq!(adapter.permission_sets.len(), 10);
    assert_eq!(adapter.semantic_issues.len(), 1);
    assert_eq!(
        adapter.semantic_issues[0].target,
        "community.lexicon.preference.ai#globalScope"
    );
    let mut interpretations = [0usize; 4];
    for set in &adapter.permission_sets {
        for permission in &set.permissions {
            interpretations[match permission.status {
                InterpretationStatus::Understood => 0,
                InterpretationStatus::Pending => 1,
                InterpretationStatus::Ignored => 2,
                InterpretationStatus::DeclaredData => 3,
            }] += 1;
        }
    }
    println!("corpus_definitions=773 values={} records={} tokens={} queries={} procedures={} subscriptions={} permission_sets={} interpretations={interpretations:?}",adapter.values.len()-1,adapter.records.len(),adapter.tokens.len(),adapter.operations.iter().filter(|o|o.kind == OperationKind::Query).count(),adapter.operations.iter().filter(|o|o.kind == OperationKind::Procedure).count(),adapter.subscriptions.len(),adapter.permission_sets.len());
    necoherence::signature_admission::check_type_signatures(&library).unwrap();
    assert_eq!(
        AtAdapterLibrary::decode(&adapter.encode(&library).unwrap(), &library).unwrap(),
        adapter
    );
    if let Some(path) = std::env::var_os("ADAPTER_JSON_OUTPUT") {
        std::fs::write(path, adapter.encode(&library).unwrap()).unwrap();
    }
    sources.reverse();
    let (reversed, other) = assemble_adapter(
        translate_with_policy(
            library_identity,
            commit,
            &sources,
            &support::profile(),
            &policy,
        )
        .unwrap(),
        inputs(),
    )
    .unwrap();
    assert_eq!(library, reversed);
    assert_eq!(
        adapter.encode(&library).unwrap(),
        other.encode(&reversed).unwrap()
    );
}
