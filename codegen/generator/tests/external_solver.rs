use neco_atproto_adapter as adapter;
use neco_atproto_generator::{
    preset,
    solve::{bounds_json, evaluate_problem},
};
use necoherence::{
    semantic_exchange as wire, semantic_types::Origin, signature_admission as admission,
    type_signatures::*,
};
use serde_json::{json, Value};

fn document(id: &str, defs: &str) -> adapter::SourceDocument {
    let bytes = format!(r#"{{"lexicon":1,"id":"{id}","defs":{defs}}}"#).into_bytes();
    adapter::SourceDocument {
        repository: "example/lexicons".into(),
        revision: "1".into(),
        path: format!("{id}.json"),
        content_digest: adapter::content_digest(&bytes),
        expected_identity: id.into(),
        bytes,
    }
}
fn fixture() -> TypeSignatureLibrary {
    let profile = preset::load(&preset::default_root()).unwrap();
    let translation = adapter::translate("example external conditions","1",&[
        document("app.example.getPost",r#"{"main":{"type":"query","output":{"encoding":"application/json","schema":{"type":"object","required":["value"],"properties":{"value":{"type":"boolean"}}}}}}"#),
        document("app.example.error",r#"{"body":{"type":"object","required":["error"],"properties":{"error":{"type":"string"}}}}"#),
    ], profile.profile()).unwrap();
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
    let external = adapter::ExternalDeclarations {
        schema: "atproto-external-conditions@1".into(),
        sources: vec![source.clone()],
        conditions: vec![adapter::ExternalConditionSpec {
            id: "header".into(),
            kind: adapter::ExternalConditionKind::Header,
            statement: "Request requires an explicit header".into(),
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
            failure_type: "app.example.error#body@/defs/body".into(),
            outcome_id: "external:header".into(),
        }],
        bindings: vec![adapter::OperationConditionBinding {
            operation: "app.example.getPost".into(),
            condition_id: "header".into(),
            root: Some(root.clone()),
        }],
    };
    let (library, at) = adapter::assemble_adapter(
        translation,
        adapter::AdapterInputs {
            external,
            auth_basis: [(
                "app.example.getPost".into(),
                adapter::AuthBasis {
                    status: adapter::AuthStatus::Required,
                    owner: "operation-owner".into(),
                    evidence: "Explicit operation requirement".into(),
                    origins: vec![root.clone()],
                },
            )]
            .into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(at.operations[0].external_outcomes, vec!["external:header"]);
    library
}
fn problem(library: &TypeSignatureLibrary, handler: bool) -> Value {
    let signatures: Value =
        serde_json::from_str(&wire::encode_type_signatures(library).unwrap()).unwrap();
    let operation = signatures["definitions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == "app.example.getPost")
        .unwrap();
    let contract = &operation["shape"]["value"];
    let basis = admission::signature_basis(library, None, &[]).unwrap();
    let basis: Value =
        serde_json::from_str(&wire::encode_signature_basis(&basis).unwrap()).unwrap();
    let reference = json!({"identity":"app.example.getPost","revision":library.revision,"content_digest":basis["graph_sha256"]});
    let mut initials = Vec::new();
    let inputs = contract["inputs"].as_array().unwrap().iter().map(|p| {
        let id = format!("initial:{}",p["id"].as_str().unwrap());
        initials.push(json!({"id":id,"contract":p["contract"],"source":{"tag":"Argument"},"resource":null}));
        json!({"id":p["id"],"contract":p["contract"],"source_constraint":{"tag":"InitialOnly","fields":{"input":id,"path":[]}},"resource_requirement":null})
    }).collect::<Vec<_>>();
    let mut outcomes = contract["outcomes"].as_array().unwrap().clone();
    for outcome in &mut outcomes {
        for port in outcome["value_ports"].as_array_mut().unwrap() {
            port["resource_production"] = Value::Null;
        }
    }
    let success = outcomes.iter().find(|o| o["id"] == "success").unwrap();
    let output = success["value_ports"][0]["contract"].clone();
    let success_cause = success["cause"].clone();
    let refusal = outcomes
        .iter()
        .find(|o| o["id"] == "external:header")
        .unwrap()["value_ports"][0]["contract"]
        .clone();
    let mut functions = vec![
        json!({"reference":reference,"form":{"tag":"Operation","value":"app.example.getPost"},"effect":contract["effect"],"inputs":inputs,"outcomes":outcomes,"resource_inputs":[],"assumption_ref":"external contract","handles_failure":null}),
    ];
    let mut sites = vec![json!({"id":"operation","function":reference})];
    let mut transforms = Vec::new();
    if handler {
        let h = json!({"identity":"recover","revision":"1","content_digest":"2".repeat(64)});
        let origin =
            json!({"tag":"Function","fields":{"function":reference,"outcome":"external:header"}});
        functions.push(json!({"reference":h,"form":{"tag":"DeclaredTransform"},"effect":{"tag":"PureFunction"},"inputs":[{"id":"error","contract":refusal,"source_constraint":{"tag":"ProducedBy","fields":{"site":"operation","outcome":"external:header","port":"error","path":[]}},"resource_requirement":null}],"outcomes":[{"id":"handled","form":{"tag":"Success"},"cause":success_cause,"value_ports":[{"id":"output","contract":output,"resource_production":null}],"produced_resources":[]}],"resource_inputs":[],"assumption_ref":"declared recovery","handles_failure":origin}));
        sites.push(json!({"id":"handler","function":h}));
        transforms.push(h);
    }
    json!({"identity":"all branches","revision":"1","basis":basis,"signatures":functions,"initial_inputs":initials,"initial_resources":[],"goal":{"outputs":[{"id":"result","contract":output,"source_constraint":{"tag":"AnyCompatible"}}],"failures":[],"final_resources":[]},"invocation_domain":{"identity":"finite","revision":"1","sites":sites,"permitted_projections":[],"permitted_constructions":[],"permitted_transforms":transforms,"guards":[]},"allowed_effects":[{"tag":"PureFunction"},{"tag":"HttpRequestResponse"}],"explicit_order":[],"selection_policy":{"tag":"RequireUnique"},"bounds":bounds_json(&necoherence::semantic_composition::SearchBounds::default()).unwrap()})
}
#[test]
fn rooted_external_condition_without_handler_is_unreachable() {
    let library = fixture();
    let result = evaluate_problem(&library, problem(&library, false)).unwrap();
    assert_eq!(result["classification"], "Unreachable");
}
#[test]
fn rooted_external_condition_with_handler_is_solved_and_admitted() {
    let library = fixture();
    let result = evaluate_problem(&library, problem(&library, true)).unwrap();
    assert_eq!(result["classification"], "Solved");
    let external = &result["composition"]["problem"]["signatures"][0]["outcomes"];
    assert!(external
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["cause"]["tag"] == "ExternalCondition"));
    let encoded = serde_json::to_string(&result["composition"]).unwrap();
    assert!(!encoded.contains("\"type_ref\""));
    assert!(!encoded.contains("\"definition_name\""));
}
#[test]
fn signature_problem_rejects_forged_basis_and_missing_type_identity() {
    let library = fixture();
    let mut forged = problem(&library, true);
    forged["basis"]["graph_sha256"] = json!("0".repeat(64));
    assert!(evaluate_problem(&library, forged).is_err());
    let mut missing = problem(&library, true);
    missing["goal"]["outputs"][0]["contract"]["type_id"] = json!("unresolved");
    assert!(evaluate_problem(&library, missing).is_err());
}
