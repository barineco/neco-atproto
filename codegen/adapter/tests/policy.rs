mod support;
use neco_atproto_adapter::*;
use necoherence::type_signatures::Shape;
use serde_json::{json, Value};

fn source(schema: &str) -> SourceDocument {
    let bytes = format!(r#"{{"lexicon":1,"id":"com.example.defs","defs":{schema}}}"#).into_bytes();
    SourceDocument {
        repository: "example/repo".to_owned(),
        revision: "version-one".to_owned(),
        path: "defs.json".to_owned(),
        content_digest: content_digest(&bytes),
        expected_identity: "com.example.defs".to_owned(),
        bytes,
    }
}
fn policy_json(doc: &SourceDocument) -> Value {
    let source = json!({"repository":doc.repository,"revision":doc.revision,"path":doc.path,"content_digest":doc.content_digest});
    json!({"schema":"atproto-document-policy@1","entries":[{
        "library_identity":"example-library","source":source,"document":doc.expected_identity,
        "definition":"com.example.defs#empty","pointer":"/defs/empty/properties",
        "condition":"MissingRequiredAttribute","treatment":"EmptyProductPending","owner":"example/source-owner",
        "evidence":[{"source":source,"locator":["pointer","/defs/empty"]}]
    }]})
}
fn decode(value: &Value) -> Result<TranslationPolicy> {
    TranslationPolicy::decode(&serde_json::to_vec(value).unwrap())
}

#[test]
fn document_missing_properties_are_strict_for_all_source_identities() {
    for schema in [
        r#"{"empty":{"type":"object"}}"#,
        r#"{"main":{"type":"query","parameters":{"type":"params"}}}"#,
    ] {
        let doc = source(schema);
        assert_eq!(
            parse_document(&doc, &support::profile())
                .unwrap_err()
                .condition,
            Condition::MissingRequiredAttribute
        );
        assert_eq!(
            parse_documents(std::slice::from_ref(&doc), &support::profile())
                .unwrap_err()
                .condition,
            Condition::MissingRequiredAttribute
        );
        assert_eq!(
            translate(
                "example-library",
                "1",
                std::slice::from_ref(&doc),
                &support::profile()
            )
            .unwrap_err()
            .condition,
            Condition::MissingRequiredAttribute
        );
        assert_eq!(
            translate_with_policy(
                "example-library",
                "1",
                &[doc],
                &support::profile(),
                &TranslationPolicy::strict()
            )
            .unwrap_err()
            .condition,
            Condition::MissingRequiredAttribute
        );
    }
}

#[test]
fn document_policy_exact_match_preserves_empty_product_pending_and_origins() {
    let doc = source(
        r##"{"empty":{"type":"object"},"use":{"type":"object","properties":{"ref":{"type":"ref","ref":"#empty"}}}}"##,
    );
    let value = policy_json(&doc);
    let policy = decode(&value).unwrap();
    policy
        .validate("example-library", std::slice::from_ref(&doc))
        .unwrap();
    assert_eq!(
        TranslationPolicy::decode(&policy.encode().unwrap()).unwrap(),
        policy
    );
    let translated =
        translate_with_policy("example-library", "1", &[doc], &support::profile(), &policy)
            .unwrap();
    assert_eq!(translated.issues.len(), 1);
    assert_eq!(translated.issues[0].owner, "example/source-owner");
    assert_eq!(translated.issues[0].path, "/defs/empty/properties");
    assert_eq!(translated.issues[0].status, SemanticStatus::Pending);
    assert_eq!(
        translated.issues[0].evidence[0].locator,
        ["pointer", "/defs/empty"]
    );
    assert!(translated
        .library
        .nodes
        .iter()
        .any(|n| n.id == "com.example.defs#empty@/defs/empty"
            && matches!(&n.shape, Shape::Product(p) if p.fields.is_empty())));
    assert!(translated
        .entrypoint_candidates
        .iter()
        .all(|c| !c.generate_entrypoint && !c.generate_value_codec));
    necoherence::signature_admission::check_type_signatures(&translated.library).unwrap();
}

#[test]
fn document_policy_mutations_reject_nonmatching_context_and_targets() {
    let doc = source(r#"{"empty":{"type":"object"}}"#);
    let base = policy_json(&doc);
    for (pointer, value, expected) in [
        (
            "/entries/0/library_identity",
            json!("other-library"),
            Condition::PolicyLibraryMismatch,
        ),
        (
            "/entries/0/source/repository",
            json!("other/repo"),
            Condition::PolicySourceMismatch,
        ),
        (
            "/entries/0/source/revision",
            json!("version-two"),
            Condition::PolicySourceMismatch,
        ),
        (
            "/entries/0/source/path",
            json!("other.json"),
            Condition::PolicySourceMismatch,
        ),
        (
            "/entries/0/source/content_digest",
            json!("0".repeat(64)),
            Condition::PolicySourceMismatch,
        ),
        (
            "/entries/0/document",
            json!("com.example.other"),
            Condition::PolicySourceMismatch,
        ),
        (
            "/entries/0/definition",
            json!("com.example.defs#other"),
            Condition::PolicyTargetMismatch,
        ),
        (
            "/entries/0/pointer",
            json!("/defs/other/properties"),
            Condition::PolicyTargetMismatch,
        ),
        (
            "/entries/0/pointer",
            json!("/defs/empty/missing/properties"),
            Condition::PolicyTargetMismatch,
        ),
    ] {
        let mut mutated = base.clone();
        *mutated.pointer_mut(pointer).unwrap() = value;
        let policy = decode(&mutated).unwrap();
        assert_eq!(
            translate_with_policy(
                "example-library",
                "1",
                std::slice::from_ref(&doc),
                &support::profile(),
                &policy
            )
            .unwrap_err()
            .condition,
            expected,
            "{pointer}"
        );
    }
    let mut changed_input = doc.clone();
    changed_input.bytes.push(b' ');
    let policy = decode(&base).unwrap();
    assert_eq!(
        translate_with_policy(
            "example-library",
            "1",
            &[changed_input],
            &support::profile(),
            &policy
        )
        .unwrap_err()
        .condition,
        Condition::DigestMismatch
    );
    assert_eq!(
        translate_with_policy("example-library", "1", &[], &support::profile(), &policy)
            .unwrap_err()
            .condition,
        Condition::PolicySourceMismatch
    );
}

#[test]
fn document_policy_decoder_rejects_invalid_version_condition_treatment_and_evidence() {
    let doc = source(r#"{"empty":{"type":"object"}}"#);
    let base = policy_json(&doc);
    for (pointer, value) in [
        ("/schema", json!("atproto-document-policy@2")),
        ("/entries/0/condition", json!("MissingAttribute")),
        ("/entries/0/treatment", json!("Accepted")),
        ("/entries/0/owner", json!("")),
        ("/entries/0/evidence", json!([])),
        ("/entries/0/evidence/0/locator", json!([])),
        ("/entries/0/source/content_digest", json!("short")),
    ] {
        let mut mutated = base.clone();
        *mutated.pointer_mut(pointer).unwrap() = value;
        assert_eq!(
            decode(&mutated).unwrap_err().condition,
            Condition::InvalidPolicy,
            "{pointer}"
        );
    }
    let mut duplicate = base.clone();
    let entry = duplicate["entries"][0].clone();
    duplicate["entries"].as_array_mut().unwrap().push(entry);
    assert_eq!(
        decode(&duplicate).unwrap_err().condition,
        Condition::DuplicatePolicy
    );
    assert_eq!(TranslationPolicy::decode(br#"{"schema":"atproto-document-policy@1","schema":"atproto-document-policy@1","entries":[]}"#).unwrap_err().condition, Condition::DuplicateKey);
    let mut invalid_evidence = base;
    invalid_evidence["entries"][0]["evidence"][0]["locator"] = json!(["pointer", "/defs/missing"]);
    assert_eq!(
        translate_with_policy(
            "example-library",
            "1",
            &[doc],
            &support::profile(),
            &decode(&invalid_evidence).unwrap()
        )
        .unwrap_err()
        .condition,
        Condition::InvalidPolicy
    );
}

#[test]
fn document_policy_rejects_existing_properties_wrong_type_and_unused_entries() {
    for schema in [
        r#"{"empty":{"type":"object","properties":{}}}"#,
        r#"{"empty":{"type":"array","items":{"type":"boolean"}}}"#,
        r#"{"empty":{"type":"object","required":["field"]}}"#,
    ] {
        let doc = source(schema);
        let policy = decode(&policy_json(&doc)).unwrap();
        assert_eq!(
            translate_with_policy("example-library", "1", &[doc], &support::profile(), &policy)
                .unwrap_err()
                .condition,
            Condition::PolicyTargetMismatch
        );
    }
    let doc =
        source(r#"{"empty":{"type":"object","properties":{},"extension":{"type":"object"}}}"#);
    let mut value = policy_json(&doc);
    value["entries"][0]["pointer"] = json!("/defs/empty/extension/properties");
    value["entries"][0]["evidence"][0]["locator"] = json!(["pointer", "/defs/empty/extension"]);
    let policy = decode(&value).unwrap();
    assert_eq!(
        translate_with_policy("example-library", "1", &[doc], &support::profile(), &policy)
            .unwrap_err()
            .condition,
        Condition::UnusedPolicy
    );
}

#[test]
fn document_policy_requires_versioned_external_evidence_and_resolves_line_ranges() {
    let doc = source(r#"{"empty":{"type":"object"}}"#);
    let bytes = b"# Language\n\n## `object`\n\nproperties are required\n".to_vec();
    let evidence = PolicyEvidenceDocument {
        source: PolicySource {
            repository: "example/specification".to_owned(),
            revision: "v1".to_owned(),
            path: "lexicon.md".to_owned(),
            content_digest: content_digest(&bytes),
        },
        bytes,
    };
    let mut value = policy_json(&doc);
    value["entries"][0]["evidence"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"source": evidence.source, "locator": ["section", "object", "lines", "3", "5"]}),
        );
    let encoded = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        translate_with_policy(
            "example-library",
            "1",
            std::slice::from_ref(&doc),
            &support::profile(),
            &TranslationPolicy::decode(&encoded).unwrap()
        )
        .unwrap_err()
        .condition,
        Condition::InvalidPolicy
    );
    let policy =
        TranslationPolicy::decode_with_evidence(&encoded, std::slice::from_ref(&evidence)).unwrap();
    let translated = translate_with_policy(
        "example-library",
        "1",
        std::slice::from_ref(&doc),
        &support::profile(),
        &policy,
    )
    .unwrap();
    assert_eq!(
        translated.issues[0].evidence[1].locator,
        ["section", "object", "lines", "3", "5"]
    );
    for (pointer, mutation) in [
        ("/entries/0/evidence/1/locator/4", json!("100")),
        ("/entries/0/evidence/1/locator/1", json!("array")),
        ("/entries/0/evidence/1/locator/3", json!("0")),
        ("/entries/0/evidence/1/locator/4", json!("2")),
    ] {
        let mut changed = value.clone();
        *changed.pointer_mut(pointer).unwrap() = mutation;
        let result = TranslationPolicy::decode_with_evidence(
            &serde_json::to_vec(&changed).unwrap(),
            std::slice::from_ref(&evidence),
        )
        .and_then(|policy| {
            translate_with_policy(
                "example-library",
                "1",
                std::slice::from_ref(&doc),
                &support::profile(),
                &policy,
            )
        });
        assert_eq!(result.unwrap_err().condition, Condition::InvalidPolicy);
    }
    let mut numeric_locator = value.clone();
    numeric_locator["entries"][0]["evidence"][1]["locator"][3] = json!(3);
    assert_eq!(
        decode(&numeric_locator).unwrap_err().condition,
        Condition::InvalidPolicy
    );
    let mut invalid_bytes = evidence;
    invalid_bytes.bytes.push(b' ');
    assert_eq!(
        TranslationPolicy::decode_with_evidence(&encoded, &[invalid_bytes])
            .unwrap_err()
            .condition,
        Condition::DigestMismatch
    );
}

#[test]
fn document_policy_cannot_authorize_an_unlisted_missing_product() {
    let doc = source(r#"{"empty":{"type":"object"},"other":{"type":"object"}}"#);
    let mut value = policy_json(&doc);
    let policy = decode(&value).unwrap();
    let failure = translate_with_policy(
        "example-library",
        "1",
        std::slice::from_ref(&doc),
        &support::profile(),
        &policy,
    )
    .unwrap_err();
    assert_eq!(failure.condition, Condition::MissingRequiredAttribute);
    assert_eq!(failure.path, "/defs/other/properties");
    let mut second = value["entries"][0].clone();
    second["definition"] = json!("com.example.defs#other");
    second["pointer"] = json!("/defs/other/properties");
    second["evidence"][0]["locator"] = json!(["pointer", "/defs/other"]);
    value["entries"].as_array_mut().unwrap().push(second);
    let first = decode(&value).unwrap();
    value["entries"].as_array_mut().unwrap().reverse();
    let reversed = decode(&value).unwrap();
    assert_eq!(first, reversed);
    let translated =
        translate_with_policy("example-library", "1", &[doc], &support::profile(), &first).unwrap();
    assert_eq!(translated.issues.len(), 2);
    assert!(translated
        .parsed_definitions
        .iter()
        .all(|d| d.semantic_status == SemanticStatus::Pending));
}
