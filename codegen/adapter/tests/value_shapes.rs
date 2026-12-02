mod support;
use neco_atproto_adapter::*;
use necoherence::semantic_types::{
    BranchSelector, FormatUse, SealedLeaf, StringLengthUnit, UnknownKind,
};
use necoherence::type_signatures::{Shape, SignatureDefinitionShape};

fn input(defs: &str) -> SourceDocument {
    let bytes = format!(r#"{{"lexicon":1,"id":"com.example.defs","defs":{defs}}}"#).into_bytes();
    SourceDocument {
        repository: "example".to_owned(),
        revision: "v1".to_owned(),
        path: "defs.json".to_owned(),
        content_digest: content_digest(&bytes),
        expected_identity: "com.example.defs".to_owned(),
        bytes,
    }
}
#[test]
fn document_all_value_shapes_preserve_explicit_constraints() {
    let translated = translate("example", "1", &[input(r##"{
      "boolean":{"type":"boolean","const":true},
      "integer":{"type":"integer","minimum":-5,"maximum":20,"enum":[-1,5,10],"default":5},
      "string":{"type":"string","format":"nsid","minLength":3,"maxLength":317,"minGraphemes":1,"maxGraphemes":317,"knownValues":["com.example.foo"],"default":"com.example.foo"},
      "bytes":{"type":"bytes","minLength":1,"maxLength":10},
      "link":{"type":"cid-link"},
      "blob":{"type":"blob","accept":["image/*"],"maxSize":100},
      "product":{"type":"object","required":["ref"],"nullable":["ref"],"properties":{
        "ref":{"type":"ref","ref":"#integer"},
        "union":{"type":"union","refs":["#product"],"closed":true},
        "unknown":{"type":"unknown"}
      }},
      "array":{"type":"array","minLength":1,"maxLength":5,"items":{"type":"ref","ref":"#product"}}
    }"##)], &support::profile()).unwrap();
    let shapes: Vec<_> = translated.library.nodes.iter().map(|n| &n.shape).collect();
    assert!(shapes
        .iter()
        .any(|s| matches!(s, Shape::Boolean(v) if v.const_value == Some(true))));
    assert!(shapes.iter().any(|s| matches!(s, Shape::Integer(v) if v.minimum.as_ref().unwrap().to_string() == "-5" && v.default_value.as_ref().unwrap().to_string() == "5")));
    assert!(shapes.iter().any(|s| matches!(s, Shape::String(v) if v.format == Some(FormatUse::Named("nsid".into())) && v.examples == ["com.example.foo"] && v.lengths.iter().any(|bound| bound.unit == StringLengthUnit::Utf8Bytes && bound.minimum == Some(3u32.into())))));
    assert!(shapes
        .iter()
        .any(|s| matches!(s, Shape::Bytes(v) if v.maximum.as_ref().unwrap().to_string() == "10")));
    assert!(shapes
        .iter()
        .any(|s| matches!(s, Shape::String(v) if v.wrapper.as_deref() == Some("reference"))));
    assert!(shapes.iter().any(|s| matches!(s, Shape::Sealed { tag, refinements } if tag == "blob" && refinements.iter().any(|r| r.key == "mimeType" && matches!(&r.leaf, SealedLeaf::String(spec) if spec.format.is_some())))));
    assert!(shapes.iter().any(|s| matches!(s, Shape::Product(v) if v.fields.iter().any(|f| f.wire_name == "ref" && f.slot.required && f.slot.nullable))));
    assert!(shapes.iter().any(|s| matches!(s, Shape::Array(v) if v.maximum.as_ref().unwrap().to_string() == "5" && !v.item.nullable)));
    assert!(shapes.iter().any(|s| matches!(s, Shape::Alias { .. })));
    assert!(shapes
        .iter()
        .any(|s| matches!(s, Shape::TaggedUnion(v) if v.branches.iter().all(|b| b.selector == BranchSelector::InternalTag))));
    assert!(shapes
        .iter()
        .any(|s| matches!(s, Shape::Unknown(UnknownKind::OrdinaryObject))));
    assert!(translated
        .library
        .definitions
        .iter()
        .all(|d| matches!(d.shape, SignatureDefinitionShape::Value(_))));
    necoherence::signature_admission::check_type_signatures(&translated.library).unwrap();
}

#[test]
fn document_profile_validates_default_formats_and_graphemes() {
    for schema in [
        r#"{"main":{"type":"string","format":"nsid","default":"invalid"}}"#,
        r#"{"main":{"type":"string","maxGraphemes":1,"default":"ab"}}"#,
    ] {
        let failure = translate("example", "1", &[input(schema)], &support::profile()).unwrap_err();
        assert_eq!(failure.condition, Condition::InvalidDefault);
        assert_eq!(failure.path, "/defs/main/default");
    }
    translate(
        "example",
        "1",
        &[input(
            r#"{"main":{"type":"string","minGraphemes":1,"maxGraphemes":1,"default":"é"}}"#,
        )],
        &support::profile(),
    )
    .unwrap();
}

#[test]
fn document_ref_and_union_validate_targets_independently() {
    for (schema, condition) in [
        (
            r##"{"token":{"type":"token"},"o":{"type":"object","properties":{"f":{"type":"ref","ref":"#token"}}}}"##,
            Condition::InvalidReferenceTarget,
        ),
        (
            r##"{"i":{"type":"integer"},"o":{"type":"object","properties":{"f":{"type":"union","refs":["#i"]}}}}"##,
            Condition::InvalidReferenceTarget,
        ),
        (
            r##"{"o":{"type":"object","properties":{"f":{"type":"ref","ref":"#bad#fragment"}}}}"##,
            Condition::UnresolvedReference,
        ),
        (
            r#"{"p":{"type":"permission","resource":"repo"}}"#,
            Condition::TypeContext,
        ),
    ] {
        assert_eq!(
            translate("example", "1", &[input(schema)], &support::profile())
                .unwrap_err()
                .condition,
            condition
        );
    }
}

#[test]
fn document_exact_values_serialize_without_numeric_loss() {
    let bytes = br#"{"a":9223372036854775807,"b":1.200e+099,"c":[false,null,"\u00e9"]}"#;
    let parsed = parse_json(bytes).unwrap();
    let serialized = serde_json::to_vec(&parsed).unwrap();
    let reparsed = parse_json(&serialized).unwrap();
    assert_eq!(serde_json::to_vec(&reparsed).unwrap(), serialized);
    assert_eq!(
        reparsed.get("b"),
        Some(&neco_atproto_adapter::ExactJson::Decimal(format!(
            "12{}.0",
            "0".repeat(98)
        )))
    );
    let normalized = br#"{"a":9223372036854775807,"b":1.25,"c":[false,null,"\u00e9"]}"#;
    let parsed_normalized = parse_json(normalized).unwrap();
    let serialized_normalized = serde_json::to_vec(&parsed_normalized).unwrap();
    assert_eq!(
        parse_json(&serialized_normalized).unwrap(),
        parsed_normalized
    );
    let failure = parse_json(br#"{"field":01}"#).unwrap_err();
    assert_eq!(failure.path, "/field");
    let failure = parse_json(br#"{"field":trueX}"#).unwrap_err();
    assert_eq!(failure.path, "/field");
}

#[test]
fn document_body_and_schema_metadata_have_distinct_targets_and_keys() {
    let translated = translate("example", "1", &[input(r#"{"main":{"type":"query","output":{"encoding":"application/json","description":"body","schema":{"type":"object","description":"schema","properties":{}}}}}"#)], &support::profile()).unwrap();
    assert_eq!(
        translated
            .library
            .annotations
            .iter()
            .filter(|a| a.key == "description")
            .count(),
        1
    );
    assert_eq!(
        translated
            .library
            .annotations
            .iter()
            .filter(|a| a.key == "/defs/main/output/description")
            .count(),
        1
    );
    necoherence::signature_admission::check_type_signatures(&translated.library).unwrap();
}
