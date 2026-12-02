use neco_atproto_generator::{preset, solve::evaluate_problem};
use necoherence::{
    semantic_exchange as wire,
    semantic_types::{Origin, SourceIdentity},
    type_signatures::*,
};
use serde_json::{json, Value};

#[test]
fn operation_cause_changes_are_rejected_before_solver_classification() {
    let profile = preset::load(&preset::default_root())
        .unwrap()
        .profile()
        .clone();
    let source = SourceIdentity {
        repository: "example/contracts".into(),
        revision: "1".into(),
        path: "contract.json".into(),
        content_digest: "1".repeat(64),
    };
    let origin = Origin {
        source: source.clone(),
        locator: vec!["/contract".into()],
    };
    let library = TypeSignatureLibrary {
        schema: "ncoh-type-signatures@1".into(),
        identity: "cause integrity".into(),
        revision: "1".into(),
        profile,
        sources: vec![source],
        provenance: vec![],
        groups: vec![],
        annotations: vec![],
        nodes: vec![TypeNodeInput {
            id: "unit".into(),
            shape: Shape::Unit,
        }],
        definitions: vec![DefinitionInput {
            id: "operation".into(),
            wire_identity: "operation".into(),
            shape: SignatureDefinitionShape::Operation(OperationContract {
                effect: necoherence::semantic_types::EffectPoint::HttpRequestResponse,
                inputs: vec![],
                outcomes: vec![SignatureOutcome {
                    id: "success".into(),
                    form: OutcomeForm::Success,
                    cause: OutcomeCause::ValueContract { origin },
                    value_ports: vec![SignaturePort {
                        id: "output".into(),
                        contract: SignatureSlot {
                            type_id: "unit".into(),
                            required: true,
                            nullable: false,
                        },
                    }],
                    produced_resources: vec![],
                }],
            }),
        }],
    };
    let signatures: Value =
        serde_json::from_str(&wire::encode_type_signatures(&library).unwrap()).unwrap();
    let mut outcome = signatures["definitions"][0]["shape"]["value"]["outcomes"][0].clone();
    outcome["value_ports"][0]["resource_production"] = Value::Null;
    outcome["cause"]["fields"]["origin"]["locator"] = json!(["/forged"]);
    let problem = json!({"signatures":[{"form":{"tag":"Operation","value":"operation"},"effect":{"tag":"HttpRequestResponse"},"inputs":[],"outcomes":[outcome]}]});
    let error = evaluate_problem(&library, problem).unwrap_err();
    assert!(error
        .observed
        .as_str()
        .unwrap()
        .contains("base operation outcome changed"));
}
