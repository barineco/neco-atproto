mod support;

use neco_atproto_adapter::*;
use necoherence::{
    semantic_types::{Origin, SourceIdentity},
    type_signatures::*,
};
use std::collections::BTreeMap;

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
fn library() -> TypeSignatureLibrary {
    translate("test","revision",&[
        document("app.example.getPost",r#"{"main":{"type":"query"}}"#),
        document("app.example.error",r#"{"body":{"type":"object","properties":{"error":{"type":"string"}},"required":["error"]}}"#),
    ],&support::profile()).unwrap().library
}
fn condition(library: &TypeSignatureLibrary, kind: ExternalConditionKind) -> ExternalDeclarations {
    let source = library.sources[0].clone();
    ExternalDeclarations {
        schema: "atproto-external-conditions@1".into(),
        sources: vec![source.clone()],
        conditions: vec![ExternalConditionSpec {
            id: "authentication".into(),
            kind,
            statement: "A versioned external requirement".into(),
            specification: Origin {
                source: source.clone(),
                locator: vec![
                    "section".into(),
                    "Authentication".into(),
                    "lines".into(),
                    "46".into(),
                    "58".into(),
                ],
            },
            failure_type: "app.example.error#body@/defs/body".into(),
            outcome_id: "external:authentication".into(),
        }],
        bindings: vec![OperationConditionBinding {
            operation: "app.example.getPost".into(),
            condition_id: "authentication".into(),
            root: Some(Origin {
                source,
                locator: vec!["/defs/main".into()],
            }),
        }],
    }
}
fn auth(library: &TypeSignatureLibrary, status: AuthStatus) -> BTreeMap<DefinitionId, AuthBasis> {
    BTreeMap::from([(
        "app.example.getPost".into(),
        AuthBasis {
            status,
            owner: "operation-owner".into(),
            evidence: "Explicit operation requirement".into(),
            origins: vec![Origin {
                source: library.sources[0].clone(),
                locator: vec!["/defs/main".into()],
            }],
        },
    )])
}
fn external_outcomes(library: &TypeSignatureLibrary) -> Vec<&SignatureOutcome> {
    library
        .definitions
        .iter()
        .flat_map(|d| match &d.shape {
            SignatureDefinitionShape::Operation(op) => op
                .outcomes
                .iter()
                .filter(|o| matches!(o.cause, OutcomeCause::ExternalCondition { .. }))
                .collect(),
            _ => vec![],
        })
        .collect()
}
#[test]
fn rooted_conditions_add_typed_declared_failure_outcomes() {
    let original = library();
    let declarations = condition(&original, ExternalConditionKind::Authentication);
    let result = apply_external_conditions(
        &original,
        &declarations,
        &auth(&original, AuthStatus::Required),
    )
    .unwrap();
    let outcomes = external_outcomes(&result);
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].form, OutcomeForm::DeclaredFailure);
    assert_eq!(outcomes[0].value_ports.len(), 1);
    assert_eq!(
        outcomes[0].value_ports[0].contract.type_id,
        declarations.conditions[0].failure_type
    );
    assert!(result.provenance.iter().any(|p|matches!(&p.target,AnnotationTarget::Outcome { definition,outcome } if definition == "app.example.getPost" && outcome == "external:authentication") && p.origins.len() == 2));
    assert_eq!(external_outcomes(&original).len(), 0);
    necoherence::signature_admission::check_type_signatures(&result).unwrap();
}
#[test]
fn unrooted_and_unauthenticated_auth_conditions_remain_catalog_data() {
    let original = library();
    let mut declarations = condition(&original, ExternalConditionKind::Authentication);
    for basis in [auth(&original, AuthStatus::None), BTreeMap::new()] {
        assert!(external_outcomes(
            &apply_external_conditions(&original, &declarations, &basis).unwrap()
        )
        .is_empty());
    }
    declarations.bindings[0].root = None;
    assert!(external_outcomes(
        &apply_external_conditions(
            &original,
            &declarations,
            &auth(&original, AuthStatus::Required)
        )
        .unwrap()
    )
    .is_empty());
    declarations.bindings.clear();
    assert!(external_outcomes(
        &apply_external_conditions(
            &original,
            &declarations,
            &auth(&original, AuthStatus::Required)
        )
        .unwrap()
    )
    .is_empty());
}
#[test]
fn generic_http_outcomes_are_independent_from_operation_auth_status() {
    let original = library();
    let declarations = condition(&original, ExternalConditionKind::Transport);
    assert_eq!(
        external_outcomes(
            &apply_external_conditions(
                &original,
                &declarations,
                &auth(&original, AuthStatus::None)
            )
            .unwrap()
        )
        .len(),
        1
    );
}
#[test]
fn invalid_locators_unresolved_sources_and_types_are_rejected() {
    let original = library();
    let valid = condition(&original, ExternalConditionKind::Header);
    for locator in [
        vec!["section", "Authentication", "lines", "0", "58"],
        vec!["section", "Authentication", "lines", "60", "58"],
        vec!["section", "Authentication", "lines", "046", "58"],
        vec!["section", "Authentication", "line", "46", "58"],
        vec!["section", "", "lines", "46", "58"],
        vec!["46", "58"],
    ] {
        let mut declarations = valid.clone();
        declarations.conditions[0].specification.locator =
            locator.into_iter().map(str::to_owned).collect();
        assert!(apply_external_conditions(&original, &declarations, &BTreeMap::new()).is_err());
    }
    let mut declarations = valid.clone();
    declarations.conditions[0].specification.source.revision = "unresolved".into();
    assert_eq!(
        apply_external_conditions(&original, &declarations, &BTreeMap::new())
            .unwrap_err()
            .condition,
        Condition::SourceIdentity
    );
    let mut declarations = valid.clone();
    declarations.conditions[0].failure_type = "unresolved".into();
    assert_eq!(
        apply_external_conditions(&original, &declarations, &BTreeMap::new())
            .unwrap_err()
            .condition,
        Condition::UnresolvedReference
    );
    let mut declarations = valid.clone();
    declarations.bindings[0].root.as_mut().unwrap().source.path = "unresolved".into();
    assert_eq!(
        apply_external_conditions(&original, &declarations, &BTreeMap::new())
            .unwrap_err()
            .condition,
        Condition::SourceIdentity
    );
    let mut declarations = valid;
    declarations.bindings[0].operation = "app.example.error#body".into();
    assert_eq!(
        apply_external_conditions(&original, &declarations, &BTreeMap::new())
            .unwrap_err()
            .condition,
        Condition::TypeContext
    );
}
#[test]
fn duplicate_condition_binding_outcome_and_empty_failure_ports_are_rejected() {
    let original = library();
    let valid = condition(&original, ExternalConditionKind::Header);
    let mut declarations = valid.clone();
    declarations
        .conditions
        .push(declarations.conditions[0].clone());
    assert_eq!(
        apply_external_conditions(&original, &declarations, &BTreeMap::new())
            .unwrap_err()
            .condition,
        Condition::DuplicateName
    );
    let mut declarations = valid.clone();
    declarations.bindings.push(declarations.bindings[0].clone());
    assert_eq!(
        apply_external_conditions(&original, &declarations, &BTreeMap::new())
            .unwrap_err()
            .condition,
        Condition::DuplicateName
    );
    let result = apply_external_conditions(&original, &valid, &BTreeMap::new()).unwrap();
    assert_eq!(
        apply_external_conditions(&result, &valid, &BTreeMap::new())
            .unwrap_err()
            .condition,
        Condition::DuplicateName
    );
    let mut invalid = original;
    if let SignatureDefinitionShape::Operation(op) = &mut invalid
        .definitions
        .iter_mut()
        .find(|d| d.id == "app.example.getPost")
        .unwrap()
        .shape
    {
        op.outcomes.push(SignatureOutcome {
            id: "failure".into(),
            form: OutcomeForm::DeclaredFailure,
            cause: OutcomeCause::ValueContract {
                origin: valid.bindings[0].root.clone().unwrap(),
            },
            value_ports: vec![],
            produced_resources: vec![],
        });
    }
    assert_eq!(
        apply_external_conditions(&invalid, &ExternalDeclarations::default(), &BTreeMap::new())
            .unwrap_err()
            .condition,
        Condition::MissingAttribute
    );
}
fn sdk_source(bytes: &[u8]) -> SourceIdentity {
    SourceIdentity {
        repository: "example/product".into(),
        revision: "revision".into(),
        path: "sdk-selection.json".into(),
        content_digest: content_digest(bytes),
    }
}
#[test]
fn sdk_selection_auth_maps_each_declared_auth_to_its_status() {
    let bytes = br#"{"schema":"atproto-sdk-selection@1","operations":[
        {"identity":"app.example.a","auth":"none"},
        {"identity":"app.example.b","auth":"optional-access"},
        {"identity":"app.example.c","auth":"access"},
        {"identity":"app.example.d","auth":"refresh"},
        {"identity":"app.example.e","auth":"service"},
        {"identity":"app.example.f","auth":"delegated-service"}],
        "subscription":{"identity":"app.example.stream","auth":"none"}}"#;
    let source = sdk_source(bytes);
    let basis = sdk_selection_auth_basis(bytes, &source).unwrap();
    let statuses: Vec<_> = basis
        .iter()
        .map(|(identity, b)| (identity.as_str(), b.status))
        .collect();
    assert_eq!(
        statuses,
        [
            ("app.example.a", AuthStatus::None),
            ("app.example.b", AuthStatus::Optional),
            ("app.example.c", AuthStatus::Required),
            ("app.example.d", AuthStatus::Required),
            ("app.example.e", AuthStatus::Required),
            ("app.example.f", AuthStatus::Required),
            ("app.example.stream", AuthStatus::None),
        ]
    );
    assert_eq!(basis["app.example.b"].evidence, "auth optional-access");
    assert_eq!(
        basis["app.example.b"].origins[0].locator,
        ["/operations/1/auth"]
    );
    assert_eq!(
        basis["app.example.stream"].origins[0].locator,
        ["/subscription/auth"]
    );
}
#[test]
fn sdk_selection_auth_rejects_absent_unknown_and_misattributed_declarations() {
    for (bytes, path, condition) in [
        (
            &br#"{"schema":"atproto-sdk-selection@1","operations":[{"identity":"app.example.a"}],"subscription":{"identity":"app.example.s","auth":"none"}}"#[..],
            "app.example.a",
            Condition::MissingAttribute,
        ),
        (
            &br#"{"schema":"atproto-sdk-selection@1","operations":[{"identity":"app.example.a","auth":"none"}],"subscription":{"identity":"app.example.s"}}"#[..],
            "app.example.s",
            Condition::MissingAttribute,
        ),
        (
            &br#"{"schema":"atproto-sdk-selection@1","operations":[{"identity":"app.example.a","auth":"pending"}],"subscription":{"identity":"app.example.s","auth":"none"}}"#[..],
            "app.example.a",
            Condition::AttributeType,
        ),
    ] {
        let failure = sdk_selection_auth_basis(bytes, &sdk_source(bytes)).unwrap_err();
        assert_eq!((failure.path.as_str(), failure.condition), (path, condition));
    }
    let bytes = br#"{"schema":"atproto-sdk-selection@1","operations":[],"subscription":{"identity":"app.example.s","auth":"none"}}"#;
    let mut source = sdk_source(bytes);
    source.content_digest = "0".repeat(64);
    assert_eq!(
        sdk_selection_auth_basis(bytes, &source)
            .unwrap_err()
            .condition,
        Condition::DigestMismatch
    );
}
#[test]
fn product_catalog_retains_twelve_conditions_and_zero_operation_bindings() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../declarations/external-conditions.json");
    let declarations = decode_external_declarations(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(declarations.conditions.len(), 12);
    assert_eq!(declarations.bindings.len(), 0);
    for condition in &declarations.conditions {
        validate_origin(&condition.specification, &declarations.sources, true).unwrap();
    }
    assert_eq!(
        decode_external_declarations(&serde_json::to_vec(&declarations).unwrap()).unwrap(),
        declarations
    );
}
#[test]
#[ignore = "requires XRPC_SOURCE"]
fn catalog_line_ranges_resolve_in_the_versioned_source() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../declarations/external-conditions.json");
    let declarations = decode_external_declarations(&std::fs::read(path).unwrap()).unwrap();
    let bytes = std::fs::read(std::env::var_os("XRPC_SOURCE").expect("XRPC_SOURCE")).unwrap();
    assert_eq!(
        content_digest(&bytes),
        declarations.sources[0].content_digest
    );
    let lines: Vec<_> = std::str::from_utf8(&bytes).unwrap().lines().collect();
    for condition in &declarations.conditions {
        let locator = &condition.specification.locator;
        let start: usize = locator[3].parse().unwrap();
        let end: usize = locator[4].parse().unwrap();
        assert!(lines[..start]
            .iter()
            .any(|line| line.trim_start_matches('#').trim() == locator[1]));
        assert!(lines[start - 1..end].iter().any(|line| !line.is_empty()));
    }
}

#[test]
fn general_provenance_locators_are_independent_from_external_section_locators() {
    let library = library();
    let source = library.sources[0].clone();
    for locator in [
        vec![],
        vec!["pointer", "/defs/globalScope"],
        vec!["lines", "195", "203"],
        vec!["upstream", "opaque-locator"],
    ] {
        let origin = Origin {
            source: source.clone(),
            locator: locator.into_iter().map(str::to_owned).collect(),
        };
        validate_origin(&origin, &library.sources, false).unwrap();
        assert!(validate_origin(&origin, &library.sources, true).is_err());
    }
    let invalid = Origin {
        source: source.clone(),
        locator: vec!["pointer".into(), String::new()],
    };
    assert_eq!(
        validate_origin(&invalid, &library.sources, false)
            .unwrap_err()
            .condition,
        Condition::AttributeType
    );
    let mut unresolved = Origin {
        source,
        locator: vec!["pointer".into(), "/defs/globalScope".into()],
    };
    unresolved.source.revision = "unresolved".into();
    assert_eq!(
        validate_origin(&unresolved, &library.sources, false)
            .unwrap_err()
            .condition,
        Condition::SourceIdentity
    );
}
