mod support;
use neco_atproto_adapter::*;
use necoherence::type_signatures::{AnnotationTarget, Shape, SignatureDefinitionShape};

fn source(id: &str, defs: &str) -> SourceDocument {
    source_json(id, &format!(r#"{{"lexicon":1,"id":"{id}","defs":{defs}}}"#))
}
fn source_json(id: &str, json: &str) -> SourceDocument {
    let bytes = json.as_bytes().to_vec();
    SourceDocument {
        repository: "example".to_owned(),
        revision: "v1".to_owned(),
        path: format!("{id}.json"),
        content_digest: content_digest(&bytes),
        expected_identity: id.to_owned(),
        bytes,
    }
}
fn result(defs: &str) -> Translation {
    translate(
        "example",
        "1",
        &[source("com.example.defs", defs)],
        &support::profile(),
    )
    .unwrap()
}
fn rejected(defs: &str, condition: Condition) {
    assert_eq!(
        translate(
            "example",
            "1",
            &[source("com.example.defs", defs)],
            &support::profile()
        )
        .unwrap_err()
        .condition,
        condition
    );
}

#[test]
fn document_exact_json_preserves_number_kind_order_and_decimals() {
    let value = parse_json(br#"{"z":1,"a":1.000e+99,"s":"\uD83D\uDE00","b":true,"n":null,"l":[]}"#)
        .unwrap();
    let members = value.object().unwrap();
    assert_eq!(members[0].0, "z");
    assert!(matches!(members[0].1, ExactJson::Integer(_)));
    assert_eq!(members[1].1, ExactJson::Decimal("1.000e+99".to_owned()));
    assert_eq!(members[2].1.text(), Some("😀"));
    for bytes in [
        b"01".as_slice(),
        b"1.",
        b"1e",
        b"+1",
        b"[1,]",
        br#""\uD800""#,
    ] {
        assert_eq!(
            parse_json(bytes).unwrap_err().condition,
            Condition::JsonSyntax
        );
    }
    let error = parse_json(br#"{"a/b":{"~":1,"\u007e":2}}"#).unwrap_err();
    assert_eq!(error.condition, Condition::DuplicateKey);
    assert_eq!(error.path, "/a~1b/~0");
    assert!(error.detail.contains("byte"));
    assert_eq!(
        parse_json(b"9223372036854775808").unwrap_err().condition,
        Condition::NumberDomain
    );
    assert_eq!(
        parse_json(b"-9223372036854775809").unwrap_err().condition,
        Condition::NumberDomain
    );
}

#[test]
fn document_failures_have_distinct_conditions_and_pointers() {
    let cases = [
        (
            r#"{"lexicon":2,"id":"com.example.defs","defs":{"main":{"type":"boolean"}}}"#,
            Condition::LexiconVersion,
            "/lexicon",
        ),
        (
            r#"{"lexicon":1,"id":"com.example.other","defs":{"main":{"type":"boolean"}}}"#,
            Condition::SourceIdentity,
            "/id",
        ),
        (
            r#"{"lexicon":1,"id":"com.example.defs","defs":{}}"#,
            Condition::EmptyDefinitions,
            "/defs",
        ),
        (
            r#"{"lexicon":1,"id":"com.example.defs","defs":{"main":{"type":"boolean","type":"integer"}}}"#,
            Condition::DuplicateKey,
            "/defs/main/type",
        ),
    ];
    for (json, condition, pointer) in cases {
        let error = translate(
            "example",
            "1",
            &[source_json("com.example.defs", json)],
            &support::profile(),
        )
        .unwrap_err();
        assert_eq!(error.condition, condition);
        assert_eq!(error.path, pointer);
    }
    rejected(r#"{"other":{"type":"query"}}"#, Condition::MainPlacement);
    rejected(
        r#"{"main":{"type":"params","properties":{}}}"#,
        Condition::TypeContext,
    );
    rejected(
        r#"{"main":{"type":"object","properties":{"f":{"type":"token"}}}}"#,
        Condition::TypeContext,
    );
    rejected(
        r#"{"main":{"type":"floating-point"}}"#,
        Condition::UnknownType,
    );
    rejected(
        r##"{"main":{"type":"object","properties":{"f":{"type":"ref","ref":"#missing"}}}}"##,
        Condition::UnresolvedReference,
    );
}

#[test]
fn document_constraints_and_presence_are_checked() {
    rejected(
        r#"{"main":{"type":"object","properties":{"f":{"type":"boolean"}},"nullable":["f","f"]}}"#,
        Condition::DuplicateName,
    );
    rejected(
        r#"{"main":{"type":"object","properties":{},"required":["missing"]}}"#,
        Condition::PresenceName,
    );
    rejected(
        r#"{"main":{"type":"integer","minimum":2,"maximum":1}}"#,
        Condition::InvalidConstraintRange,
    );
    rejected(
        r#"{"main":{"type":"integer","default":0,"minimum":1}}"#,
        Condition::InvalidDefault,
    );
    rejected(
        r#"{"main":{"type":"string","default":"abc","maxLength":2}}"#,
        Condition::InvalidDefault,
    );
    rejected(
        r#"{"main":{"type":"string","const":"x","default":"x"}}"#,
        Condition::ExclusiveAttributes,
    );
    rejected(
        r#"{"main":{"type":"array","items":{"type":"boolean"},"minLength":-1}}"#,
        Condition::InvalidConstraintRange,
    );
    rejected(
        r#"{"main":{"type":"query","input":{"encoding":"application/json"}}}"#,
        Condition::TypeContext,
    );
    rejected(
        r#"{"main":{"type":"query","parameters":{"type":"params","properties":{},"nullable":[]}}}"#,
        Condition::TypeContext,
    );
    rejected(
        r#"{"main":{"type":"subscription","message":{"schema":{"type":"object","properties":{}}}}}"#,
        Condition::TypeContext,
    );
    rejected(
        r#"{"main":{"type":"blob","accept":["text/ht*"]}}"#,
        Condition::InvalidConstraintRange,
    );
    rejected(
        r##"{"main":{"type":"object","properties":{"f":{"type":"union","refs":[],"closed":true}}}}"##,
        Condition::EmptyClosedUnion,
    );
}

#[test]
fn document_recursive_objects_arrays_and_unions_form_finite_graphs() {
    let translated = result(
        r##"{
      "node":{"type":"object","properties":{
        "parent":{"type":"ref","ref":"#node"},
        "children":{"type":"array","items":{"type":"union","refs":["#node"]}}
      }},
      "sequence":{"type":"array","items":{"type":"ref","ref":"#sequence"}}
    }"##,
    );
    assert_eq!(translated.library.definitions.len(), 2);
    assert_eq!(
        translated
            .library
            .nodes
            .iter()
            .map(|node| &node.id)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        translated.library.nodes.len()
    );
    assert!(translated
        .library
        .nodes
        .iter()
        .flat_map(|node| node.shape.references())
        .all(|reference| translated
            .library
            .nodes
            .iter()
            .any(|node| node.id == reference)));
    let node = "com.example.defs#node@/defs/node";
    assert!(translated
        .library
        .nodes
        .iter()
        .any(|n| matches!(&n.shape, Shape::Alias { target } if target == node)));
    assert!(translated.library.nodes.iter().any(|n| matches!(&n.shape, Shape::TaggedUnion(u) if u.branches[0].wire_tag == "com.example.defs#node")));
}

#[test]
fn document_input_and_property_order_preserve_library_identity() {
    let a = source_json(
        "com.example.defs",
        r##"{"lexicon":1,"id":"com.example.defs","description":"doc","defs":{"node":{"type":"object","description":"node","properties":{"z":{"type":"integer"},"a":{"type":"ref","ref":"#node"}}},"symbol":{"type":"token"}}}"##,
    );
    let b = source_json(
        "com.example.defs",
        r##"{"description":"doc","defs":{"symbol":{"type":"token"},"node":{"properties":{"a":{"ref":"#node","type":"ref"},"z":{"type":"integer"}},"description":"node","type":"object"}},"id":"com.example.defs","lexicon":1}"##,
    );
    let mut b = b;
    b.content_digest = content_digest(&b.bytes);
    let x = translate("example", "1", &[a], &support::profile()).unwrap();
    let y = translate("example", "1", &[b], &support::profile()).unwrap();
    assert_eq!(x.library.nodes, y.library.nodes);
    assert_eq!(x.library.definitions, y.library.definitions);
    assert_eq!(x.library.groups, y.library.groups);
    assert_eq!(x.library.annotations, y.library.annotations);
    assert_eq!(x.type_ids, y.type_ids);
    let second = source(
        "com.example.other",
        r##"{"main":{"type":"array","items":{"type":"ref","ref":"com.example.defs#node"}}}"##,
    );
    let first = source(
        "com.example.defs",
        r#"{"node":{"type":"object","properties":{}}}"#,
    );
    let forward = translate(
        "example",
        "1",
        &[first.clone(), second.clone()],
        &support::profile(),
    )
    .unwrap();
    let reverse = translate("example", "1", &[second, first], &support::profile()).unwrap();
    assert_eq!(forward.library, reverse.library);
}

#[test]
fn document_metadata_and_pending_attributes_are_preserved() {
    let translated = translate("example", "1", &[source_json("com.example.defs", r#"{"lexicon":1,"id":"com.example.defs","description":"document text","defs":{"main":{"type":"object","description":"definition text","properties":{"a/b~":{"type":"integer","description":"field text","future":{"z":null,"a":1.20}}}}}}"#)], &support::profile()).unwrap();
    let annotations = &translated.library.annotations;
    assert!(annotations.iter().any(|a| a.target
        == AnnotationTarget::Group("com.example.defs".to_owned())
        && a.key == "description"));
    assert!(annotations.iter().any(|a| a.target
        == AnnotationTarget::Definition("com.example.defs".to_owned())
        && a.key == "description"));
    assert!(annotations.iter().any(|a| a.target
        == AnnotationTarget::Type("com.example.defs@/defs/main".to_owned())
        && a.key == "description"));
    assert_eq!(translated.pending.len(), 1);
    let pending = &translated.pending[0];
    assert_eq!(pending.status, AttributeStatus::Pending);
    assert_eq!(pending.pointer, "/defs/main/properties/a~1b~0/future");
    assert_eq!(
        pending.value.get("a"),
        Some(&ExactJson::Decimal("1.20".to_owned()))
    );
    assert!(translated.type_ids.contains_key(&TypeLocation {
        definition: "com.example.defs".to_owned(),
        pointer: "/defs/main/properties/a~1b~0".to_owned()
    }));
}

#[test]
fn document_definition_kinds_include_permission_marker_symbol_message_and_operation() {
    let docs = [
        source(
            "com.example.scope",
            r#"{"main":{"type":"permission-set","title":"Scope","title:lang":{"ja":"権限"},"permissions":[]}}"#,
        ),
        source(
            "com.example.defs",
            r#"{"event":{"type":"object","properties":{}},"token":{"type":"token"}}"#,
        ),
        source(
            "com.example.subscribe",
            r#"{"main":{"type":"subscription","message":{"schema":{"type":"union","refs":["com.example.defs#event"]}}}}"#,
        ),
        source(
            "com.example.query",
            r#"{"main":{"type":"query","output":{"encoding":"application/octet-stream"},"errors":[{"name":"Bad","description":"bad value"}]}}"#,
        ),
    ];
    let translated = translate("example", "1", &docs, &support::profile()).unwrap();
    let definitions = &translated.library.definitions;
    assert!(definitions
        .iter()
        .any(|d| matches!(d.shape, SignatureDefinitionShape::Symbol(_))));
    assert!(definitions
        .iter()
        .any(|d| matches!(d.shape, SignatureDefinitionShape::Message(_))));
    assert!(definitions
        .iter()
        .any(|d| matches!(d.shape, SignatureDefinitionShape::Operation(_))));
    assert!(translated
        .library
        .nodes
        .iter()
        .any(|n| n.id == "com.example.scope@/defs/main" && n.shape == Shape::Unit));
    let candidate = translated
        .entrypoint_candidates
        .iter()
        .find(|c| c.definition == "com.example.scope")
        .unwrap();
    assert!(!candidate.generate_entrypoint && !candidate.generate_value_codec);
    let message_candidate = translated
        .entrypoint_candidates
        .iter()
        .find(|c| c.definition == "com.example.subscribe")
        .unwrap();
    assert!(message_candidate.generate_entrypoint && message_candidate.generate_value_codec);
    assert!(translated.library.annotations.iter().any(
        |a| matches!(&a.target, AnnotationTarget::Outcome { outcome, .. } if outcome == "error:Bad")
            && a.key == "description"
    ));
    assert!(translated.library.nodes.iter().any(|n| matches!(&n.shape, Shape::RawBody { encoding } if encoding == "application/octet-stream")));
}

#[test]
fn document_digest_and_source_duplicates_are_rejected() {
    let mut doc = source("com.example.defs", r#"{"main":{"type":"boolean"}}"#);
    doc.bytes.push(b' ');
    assert_eq!(
        parse_document(&doc, &support::profile())
            .unwrap_err()
            .condition,
        Condition::DigestMismatch
    );
    doc.content_digest = content_digest(&doc.bytes);
    assert_eq!(
        translate("example", "1", &[doc.clone(), doc], &support::profile())
            .unwrap_err()
            .condition,
        Condition::DuplicateSource
    );
}

#[test]
fn document_missing_properties_preserves_pending_issue_and_excludes_dependent_entrypoints() {
    let doc = source(
        "com.example.defs",
        r##"{"empty":{"type":"object"},"other":{"type":"object","properties":{"field":{"type":"ref","ref":"#empty"}}}}"##,
    );
    let evidence = PolicyEvidence {
        source: PolicySource::from(&doc.source_identity()),
        locator: vec!["pointer".to_owned(), "/defs/empty".to_owned()],
    };
    let policy = TranslationPolicy::new(vec![PolicyEntry {
        library_identity: "example".to_owned(),
        source: evidence.source.clone(),
        document: "com.example.defs".to_owned(),
        definition: "com.example.defs#empty".to_owned(),
        pointer: "/defs/empty/properties".to_owned(),
        condition: Condition::MissingRequiredAttribute,
        treatment: PolicyTreatment::EmptyProductPending,
        owner: "example".to_owned(),
        evidence: vec![evidence.clone(), evidence],
    }])
    .unwrap();
    assert_eq!(
        translate(
            "example",
            "1",
            std::slice::from_ref(&doc),
            &support::profile()
        )
        .unwrap_err()
        .condition,
        Condition::MissingRequiredAttribute
    );
    let translated =
        translate_with_policy("example", "1", &[doc], &support::profile(), &policy).unwrap();
    assert_eq!(translated.issues.len(), 1);
    assert_eq!(
        translated.issues[0].condition,
        Condition::MissingRequiredAttribute
    );
    assert_eq!(translated.issues[0].path, "/defs/empty/properties");
    assert_eq!(translated.issues[0].evidence.len(), 2);
    assert!(translated
        .parsed_definitions
        .iter()
        .all(|d| d.semantic_status == SemanticStatus::Pending));
    assert_eq!(
        translated.documents[0].semantic_status,
        SemanticStatus::Pending
    );
    assert!(translated
        .entrypoint_candidates
        .iter()
        .all(|c| !c.generate_entrypoint && !c.generate_value_codec));
    assert!(translated
        .library
        .nodes
        .iter()
        .any(|n| n.id == "com.example.defs#empty@/defs/empty"
            && matches!(&n.shape, Shape::Product(p) if p.fields.is_empty())));
    assert!(necoherence::signature_admission::check_type_signatures(&translated.library).is_ok());
    rejected(r#"{"main":{"type":"array"}}"#, Condition::MissingAttribute);
    rejected(
        r#"{"main":{"type":"object","required":["missing"]}}"#,
        Condition::MissingRequiredAttribute,
    );
}

#[test]
fn document_synthetic_type_ids_and_declared_origins_have_independent_locations() {
    let documents = [
        source("com.example.query", r#"{"main":{"type":"query"}}"#),
        source(
            "com.example.raw",
            r#"{"main":{"type":"procedure","parameters":{"type":"params","properties":{}},"input":{"encoding":"application/octet-stream"},"output":{"encoding":"application/json"}}}"#,
        ),
        source(
            "com.example.typed",
            r#"{"main":{"type":"procedure","input":{"encoding":"application/json","schema":{"type":"object","properties":{"a/b~":{"type":"boolean"}}}},"output":{"encoding":"application/json","schema":{"type":"object","properties":{}}}}}"#,
        ),
        source(
            "com.example.scope",
            r#"{"main":{"type":"permission-set","permissions":[]}}"#,
        ),
        source(
            "com.example.subscribe",
            r#"{"main":{"type":"subscription","message":{"schema":{"type":"union","refs":[]}},"errors":[{"name":"Bad","description":"stream error"}]}}"#,
        ),
    ];
    let translated = translate("example", "1", &documents, &support::profile()).unwrap();
    for binding in &translated.library.provenance {
        for origin in &binding.origins {
            assert_eq!(origin.locator.len(), 1);
            let source = documents
                .iter()
                .find(|s| s.source_identity() == origin.source)
                .unwrap();
            let json: serde_json::Value = serde_json::from_slice(&source.bytes).unwrap();
            assert!(
                json.pointer(&origin.locator[0]).is_some(),
                "{:?}: {:?}",
                binding.target,
                origin
            );
        }
    }
    for (definition, key, expected_origin) in [
        ("com.example.query", "parameters", "/defs/main"),
        ("com.example.query", "input", "/defs/main"),
        ("com.example.query", "output", "/defs/main"),
        ("com.example.raw", "parameters", "/defs/main/parameters"),
        ("com.example.raw", "input", "/defs/main/input"),
        ("com.example.raw", "output", "/defs/main/output"),
        ("com.example.typed", "parameters", "/defs/main"),
        ("com.example.subscribe", "parameters", "/defs/main"),
    ] {
        let id = format!("{definition}@/defs/main/{key}");
        assert_eq!(
            translated.type_ids.get(&TypeLocation {
                definition: definition.to_owned(),
                pointer: format!("/defs/main/{key}")
            }),
            Some(&id)
        );
        let binding = translated
            .library
            .provenance
            .iter()
            .find(|p| p.target == AnnotationTarget::Type(id.clone()))
            .unwrap();
        assert_eq!(binding.origins[0].locator, [expected_origin]);
    }
    for (definition, expected_origin) in [
        ("com.example.query", "/defs/main"),
        ("com.example.raw", "/defs/main/output"),
        ("com.example.typed", "/defs/main/output"),
    ] {
        let operation = translated
            .library
            .definitions
            .iter()
            .find(|d| d.id == definition)
            .unwrap();
        let SignatureDefinitionShape::Operation(operation) = &operation.shape else {
            panic!("expected operation")
        };
        let success = operation
            .outcomes
            .iter()
            .find(|o| o.id == "success")
            .unwrap();
        let necoherence::type_signatures::OutcomeCause::ValueContract { origin } = &success.cause
        else {
            panic!("expected value contract")
        };
        assert_eq!(origin.locator, [expected_origin]);
        let binding = translated
            .library
            .provenance
            .iter()
            .find(|p| {
                p.target
                    == AnnotationTarget::Outcome {
                        definition: definition.to_owned(),
                        outcome: "success".to_owned(),
                    }
            })
            .unwrap();
        assert_eq!(binding.origins[0], *origin);
    }
    assert_eq!(
        translated
            .library
            .nodes
            .iter()
            .filter(|n| n.shape == Shape::Unit)
            .count(),
        6
    );
    assert!(translated.library.annotations.iter().any(|a| a.target
        == AnnotationTarget::Definition("com.example.subscribe".to_owned())
        && a.key == "/defs/main/errors/0/description"));
}

fn unknown_attribute_source(repository: &str) -> SourceDocument {
    let mut document = source_json(
        "com.example.defs",
        r#"{"lexicon":1,"id":"com.example.defs","documentExtension":{"v":null},"defs":{"main":{"type":"object","definitionExtension":true,"properties":{"a/b~":{"type":"integer","fieldExtension":[1,"text"]}}}}}"#,
    );
    document.repository = repository.to_owned();
    document
}

fn assert_unknown_owner_and_evidence(repository: &str) {
    let input = unknown_attribute_source(repository);
    let translated = translate(
        "owner-test",
        "1",
        std::slice::from_ref(&input),
        &support::profile(),
    )
    .unwrap();
    assert_eq!(translated.pending.len(), 3);
    let json: serde_json::Value = serde_json::from_slice(&input.bytes).unwrap();
    for attribute in &translated.pending {
        assert_eq!(attribute.owner, input.repository);
        assert_eq!(attribute.evidence.source, input.source_identity());
        assert_eq!(attribute.evidence.locator, [attribute.pointer.as_str()]);
        assert!(json.pointer(&attribute.pointer).is_some());
        assert_eq!(attribute.status, AttributeStatus::Pending);
    }
    assert_eq!(
        translated.documents[0].unknown_attributes[0].owner,
        repository
    );
    assert!(translated.parsed_definitions[0]
        .unknown_attributes
        .iter()
        .all(|a| a.owner == repository));
}

#[test]
fn document_synthetic_unknown_attributes_use_the_source_owner_and_evidence() {
    assert_unknown_owner_and_evidence("checker:primary-source-cases");
}

#[test]
fn document_official_unknown_attributes_use_the_versioned_repository_owner() {
    assert_unknown_owner_and_evidence("bluesky-social/atproto");
}

#[test]
fn document_community_unknown_attributes_use_the_versioned_repository_owner() {
    assert_unknown_owner_and_evidence("lexicon-community/lexicon");
}

#[test]
fn document_owner_mutation_changes_pending_ownership_and_preserves_schema_projection() {
    let original = unknown_attribute_source("checker:primary-source-cases");
    let mut changed = original.clone();
    changed.repository = "bluesky-social/atproto".to_owned();
    let first = translate(
        "owner-test",
        "1",
        std::slice::from_ref(&original),
        &support::profile(),
    )
    .unwrap();
    let second = translate(
        "owner-test",
        "1",
        std::slice::from_ref(&changed),
        &support::profile(),
    )
    .unwrap();
    assert_eq!(first.library.nodes, second.library.nodes);
    assert_eq!(first.library.definitions, second.library.definitions);
    assert_eq!(first.library.groups, second.library.groups);
    assert_eq!(first.library.annotations, second.library.annotations);
    assert_ne!(first.library.provenance, second.library.provenance);
    for (before, after) in first.pending.iter().zip(&second.pending) {
        assert_eq!(before.pointer, after.pointer);
        assert_eq!(before.value, after.value);
        assert_eq!(before.owner, original.repository);
        assert_eq!(after.owner, changed.repository);
        assert_eq!(before.evidence.source, original.source_identity());
        assert_eq!(after.evidence.source, changed.source_identity());
        let mut mutated = after.clone();
        mutated.owner = "neco-atproto".to_owned();
        assert_ne!(mutated, *after);
        assert_ne!(mutated.owner, mutated.evidence.source.repository);
    }
}
