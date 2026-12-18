use crate::{
    failure::{Condition, Failure, Result},
    input,
    signature_exchange::{failed, ProductSignature},
};
use neco_quotient_certificate::RefinementOutcome;
use necoherence::{
    semantic_composition as c, semantic_exchange as wire,
    semantic_types::{FormatUse, Origin, SlotContract, SourceIdentity, TypeShape},
    signature_admission as admission,
    type_signatures::*,
};
use necoherence_composition_solver::{
    closure::{CompositionDecision, ConnectionFailure, SelectionEvidence},
    composition_search, document,
    enumeration::{admissible_sites, candidate_values},
    search_state::{effective_projection, SearchState},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};

pub fn bounds_json(bounds: &c::SearchBounds) -> Result<Value> {
    if bounds.resource_bounds.is_some() {
        return Err(Failure::new(
            "bounds",
            Condition::Schema,
            "search bounds without resource bounds",
            "resource bounds",
        ));
    }
    Ok(json!({
        "max_expanded_states": bounds.max_expanded_states.to_string(),
        "max_binding_candidates": bounds.max_binding_candidates.to_string(),
        "max_type_obligations": bounds.max_type_obligations.to_string(),
        "max_branch_nodes": bounds.max_branch_nodes.to_string(),
        "resource_bounds": null,
        "max_sample_length": bounds.max_sample_length.to_string(),
    }))
}

#[derive(Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Supply {
    Initial {
        input: String,
        path: Vec<String>,
    },
    Produced {
        site: String,
        outcome: String,
        port: String,
        path: Vec<String>,
    },
}
impl Supply {
    fn wire(&self) -> Value {
        match self {
            Self::Initial { input, path } => {
                json!({"tag":"InitialOnly","fields":{"input":input,"path":value_path(path)}})
            }
            Self::Produced {
                site,
                outcome,
                port,
                path,
            } => {
                json!({"tag":"ProducedBy","fields":{"site":site,"outcome":outcome,"port":port,"path":value_path(path)}})
            }
        }
    }
    fn matches(&self, value: &c::ValueRef) -> bool {
        let fields = |path: &[String]| {
            path.iter()
                .cloned()
                .map(necoherence::semantic_types::PathStep::Field)
                .collect::<Vec<_>>()
        };
        match (self, &value.producer) {
            (Self::Initial { input, path }, c::ProducerRef::Initial(actual)) => {
                input == &actual.0 && value.path == fields(path)
            }
            (
                Self::Produced {
                    site,
                    outcome,
                    port,
                    path,
                },
                c::ProducerRef::InvocationOutcome {
                    site: s,
                    outcome: o,
                    port: p,
                },
            ) => site == &s.0 && outcome == &o.0 && port == &p.0 && value.path == fields(path),
            _ => false,
        }
    }
}
#[derive(Deserialize)]
struct Operation {
    site: String,
    definition: DefinitionId,
    input: String,
}
#[derive(Deserialize)]
struct Projection {
    source: String,
    path: Vec<String>,
}
#[derive(Deserialize)]
struct Construction {
    identity: String,
    #[serde(rename = "type")]
    type_name: String,
    bindings: BTreeMap<String, String>,
}
#[derive(Deserialize)]
struct Goal {
    #[serde(rename = "type")]
    type_name: String,
    source: Supply,
}
#[derive(Deserialize, Serialize)]
enum Presence {
    Required,
    Optional,
}
#[derive(Deserialize, Serialize)]
struct Binding {
    source: String,
    presence: Presence,
}
#[derive(Deserialize)]
struct Problem {
    identity: String,
    initials: Vec<String>,
    bindings: BTreeMap<String, Binding>,
    selection_policy: String,
    max_expanded_states: Option<usize>,
}
#[derive(Deserialize)]
struct Declaration {
    identity: String,
    types: BTreeMap<String, TypeId>,
    supplies: BTreeMap<String, Supply>,
    initial_types: BTreeMap<String, String>,
    operations: Vec<Operation>,
    projections: Vec<Projection>,
    constructions: Vec<Construction>,
    goal: Goal,
    problems: Vec<Problem>,
}
fn value_path(fields: &[String]) -> Value {
    json!(fields
        .iter()
        .map(|field| json!({"tag":"Field","value":field}))
        .collect::<Vec<_>>())
}
fn slot(type_id: &str) -> Value {
    json!({"type_id":type_id,"required":true,"nullable":false})
}
fn missing(identity: &str, category: &str) -> Failure {
    Failure::new(identity, Condition::MissingIdentity, category, "absent")
}
fn field<'a>(value: &'a Value, identity: &str, key: &str) -> Result<&'a Value> {
    value
        .get(key)
        .ok_or_else(|| Failure::new(identity, Condition::MissingField, key, "absent"))
}
fn definition_schema<'a>(encoded: &'a Value, id: &str) -> Result<&'a Value> {
    field(field(encoded, id, "shape")?, id, "value")
}
fn type_id<'a>(declaration: &'a Declaration, name: &str) -> Result<&'a str> {
    declaration
        .types
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| missing(name, "declared TypeId"))
}
fn supply(declaration: &Declaration, name: &str) -> Result<Value> {
    declaration
        .supplies
        .get(name)
        .map(Supply::wire)
        .ok_or_else(|| missing(name, "declared supply"))
}
fn any() -> Value {
    json!({"tag":"AnyCompatible"})
}
fn initial(id: &str, contract: Value) -> Value {
    json!({"id":id,"contract":contract,"source":{"tag":"Argument"},"resource":null})
}

fn composition(
    library: &TypeSignatureLibrary,
    declaration: &Declaration,
    problem: &Problem,
    revision: &str,
) -> Result<Value> {
    let basis = admission::signature_basis(library, None, &[]).map_err(failed)?;
    let basis: Value = input::parse(
        wire::encode_signature_basis(&basis)
            .map_err(failed)?
            .as_bytes(),
        "composition basis",
    )?;
    let signatures: Value = input::parse(
        wire::encode_type_signatures(library)
            .map_err(failed)?
            .as_bytes(),
        "library",
    )?;
    let mut functions = Vec::new();
    let mut sites = Vec::new();
    let mut failures = Vec::new();
    let mut initials = problem
        .initials
        .iter()
        .map(|identity| {
            let name = declaration
                .initial_types
                .get(identity)
                .ok_or_else(|| missing(identity, "initial type"))?;
            Ok(initial(identity, slot(type_id(declaration, name)?)))
        })
        .collect::<Result<Vec<_>>>()?;
    for operation in &declaration.operations {
        let definition = library
            .definitions
            .iter()
            .find(|d| d.id == operation.definition)
            .ok_or_else(|| missing(&operation.definition, "operation DefinitionId"))?;
        let SignatureDefinitionShape::Operation(contract) = &definition.shape else {
            return Err(Failure::new(
                &operation.definition,
                Condition::Schema,
                "OperationContract",
                "other shape",
            ));
        };
        let encoded = field(&signatures, "library", "definitions")?
            .as_array()
            .and_then(|defs| {
                defs.iter()
                    .find(|d| d.get("id").and_then(Value::as_str) == Some(definition.id.as_str()))
            })
            .ok_or_else(|| missing(&definition.id, "wire definition"))?;
        let schema = definition_schema(encoded, &definition.id)?;
        let graph_sha256 = field(&basis, "composition basis", "graph_sha256")?;
        let reference = json!({"identity":definition.wire_identity,"revision":library.revision,"content_digest":graph_sha256});
        let mut ports = Vec::new();
        for port in &contract.inputs {
            let binding = if library
                .nodes
                .iter()
                .any(|n| n.id == port.contract.type_id && n.shape == Shape::Unit)
            {
                let id = format!("{}:{}:unit", operation.site, port.id);
                initials.push(initial(&id, slot(&port.contract.type_id)));
                Supply::Initial {
                    input: id,
                    path: vec![],
                }
                .wire()
            } else if port.contract.type_id == type_id(declaration, &operation.input)? {
                problem
                    .bindings
                    .get(&operation.input)
                    .map(|binding| supply(declaration, &binding.source))
                    .transpose()?
                    .unwrap_or_else(any)
            } else {
                return Err(Failure::new(
                    &operation.definition,
                    Condition::Schema,
                    "declared input TypeId or Unit port",
                    port.contract.type_id.clone(),
                ));
            };
            let encoded_port = schema
                .get("inputs")
                .and_then(Value::as_array)
                .and_then(|ps| {
                    ps.iter()
                        .find(|p| p.get("id").and_then(Value::as_str) == Some(port.id.as_str()))
                })
                .ok_or_else(|| missing(&port.id, "operation port"))?;
            ports.push(json!({"id":port.id,"contract":encoded_port.get("contract"),"source_constraint":binding,"resource_requirement":null}));
        }
        let mut outcomes = schema
            .get("outcomes")
            .and_then(Value::as_array)
            .ok_or_else(|| missing(&definition.id, "outcomes"))?
            .clone();
        for outcome in &mut outcomes {
            for port in outcome
                .get_mut("value_ports")
                .and_then(Value::as_array_mut)
                .ok_or_else(|| missing(&definition.id, "outcome ports"))?
            {
                port.as_object_mut()
                    .ok_or_else(|| missing(&definition.id, "outcome port object"))?
                    .insert("resource_production".into(), Value::Null);
            }
        }
        for outcome in &contract.outcomes {
            if outcome.form == OutcomeForm::DeclaredFailure
                && matches!(outcome.cause, OutcomeCause::ValueContract { .. })
            {
                for port in &outcome.value_ports {
                    let contract = schema
                        .get("outcomes")
                        .and_then(Value::as_array)
                        .and_then(|os| {
                            os.iter().find(|o| {
                                o.get("id").and_then(Value::as_str) == Some(outcome.id.as_str())
                            })
                        })
                        .and_then(|o| o.get("value_ports"))
                        .and_then(Value::as_array)
                        .and_then(|ps| {
                            ps.iter().find(|p| {
                                p.get("id").and_then(Value::as_str) == Some(port.id.as_str())
                            })
                        })
                        .and_then(|p| p.get("contract"))
                        .ok_or_else(|| missing(&port.id, "failure port"))?
                        .clone();
                    failures.push(json!({"id":format!("{}:{}:{}",definition.id,outcome.id,port.id),"origin":{"tag":"Function","fields":{"function":reference,"outcome":outcome.id}},"contract":contract,"final_resources":[]}));
                }
            }
        }
        functions.push(json!({"reference":reference,"form":{"tag":"Operation","value":definition.id},"effect":schema.get("effect"),"inputs":ports,"outcomes":outcomes,"resource_inputs":[],"assumption_ref":format!("{}#{}",declaration.identity,operation.site),"handles_failure":null}));
        sites.push(json!({"id":operation.site,"function":reference}));
    }
    let projections = declaration
        .projections
        .iter()
        .map(|p| {
            Ok(json!({"source_type":type_id(declaration,&p.source)?,"path":value_path(&p.path)}))
        })
        .collect::<Result<Vec<_>>>()?;
    let constructions = declaration.constructions.iter().map(|construction| {
        let constraints = construction.bindings.iter().filter_map(|(field,name)|problem.bindings.get(name).map(|binding|(field,binding))).map(|(field,binding)|Ok(json!({"field":field,"source":supply(declaration,&binding.source)?,"presence":{"tag":binding.presence}}))).collect::<Result<Vec<_>>>()?;
        Ok(json!({"identity":construction.identity,"type_id":type_id(declaration,&construction.type_name)?,"nested_fields":[],"field_constraints":constraints}))
    }).collect::<Result<Vec<_>>>()?;
    if !matches!(
        problem.selection_policy.as_str(),
        "RequireUnique" | "AnyFeasible"
    ) {
        return Err(Failure::new(
            &problem.identity,
            Condition::Schema,
            "selection policy",
            problem.selection_policy.clone(),
        ));
    }
    let bounds = c::SearchBounds {
        max_expanded_states: problem
            .max_expanded_states
            .map(necoherence::Natural::from)
            .unwrap_or(c::SearchBounds::default().max_expanded_states),
        max_sample_length: necoherence::Natural::from(59u32),
        ..c::SearchBounds::default()
    };
    Ok(
        json!({"identity":format!("{}#{}",declaration.identity,problem.identity),"revision":revision,"basis":basis,"signatures":functions,"initial_inputs":initials,"initial_resources":[],"goal":{"outputs":[{"id":"output","contract":slot(type_id(declaration,&declaration.goal.type_name)?),"source_constraint":declaration.goal.source.wire()}],"failures":failures,"final_resources":[]},"invocation_domain":{"identity":declaration.identity,"revision":revision,"sites":sites,"permitted_projections":projections,"permitted_constructions":constructions,"permitted_transforms":[],"guards":[]},"allowed_effects":[{"tag":"HttpRequestResponse"}],"explicit_order":[],"selection_policy":{"tag":problem.selection_policy},"bounds":bounds_json(&bounds)?}),
    )
}

fn cause(value: &Value) -> Result<OutcomeCause> {
    let tag = field(value, "outcome cause", "tag")?
        .as_str()
        .ok_or_else(|| failed("outcome cause"))?;
    let fields = field(value, "outcome cause", "fields")?;
    let origin = match tag {
        "ValueContract" => field(fields, "outcome cause", "origin")?,
        "ExternalCondition" => field(fields, "outcome cause", "specification")?,
        _ => return Err(failed("outcome cause")),
    };
    let source = field(origin, "outcome cause", "source")?;
    let text = |value: &Value, key: &str| {
        field(value, "outcome cause", key)?
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| missing(key, "origin string"))
    };
    let origin = Origin {
        source: SourceIdentity {
            repository: text(source, "repository")?,
            revision: text(source, "revision")?,
            path: text(source, "path")?,
            content_digest: text(source, "content_digest")?,
        },
        locator: input::parse(
            &serde_json::to_vec(field(origin, "outcome cause", "locator")?).map_err(failed)?,
            "origin locator",
        )?,
    };
    Ok(if tag == "ValueContract" {
        OutcomeCause::ValueContract { origin }
    } else {
        OutcomeCause::ExternalCondition {
            specification: origin,
        }
    })
}
fn format_type(library: &TypeSignatureLibrary, id: &str) -> Value {
    match library.nodes.iter().find(|n| n.id == id).map(|n| &n.shape) {
        Some(Shape::Alias { target }) => format_type(library, target),
        Some(Shape::String(s)) => {
            json!({"type":"string","format":match &s.format { Some(FormatUse::Named(name)) => Some(name.as_str()), _ => None }})
        }
        Some(Shape::Product(_)) => json!({"type":"object","format":null}),
        Some(Shape::Unknown(_)) => json!({"type":"unknown","format":null}),
        shape => json!({"type":format!("{shape:?}"),"format":null}),
    }
}
fn connection(library: &TypeSignatureLibrary, failure: &ConnectionFailure) -> Value {
    let source = failure
        .counterexample
        .source
        .type_ref
        .definition_name
        .as_ref();
    let target = failure.destination.type_ref.definition_name.as_ref();
    let source_format = format_type(library, source);
    let target_format = format_type(library, target);
    json!({"kind":"ConnectionFailure","source_type_id":source,"target_type_id":target,"source_type":source_format.get("type"),"source_format":source_format.get("format"),"target_type":target_format.get("type"),"target_format":target_format.get("format"),"counterexample":format!("{:?}",failure.counterexample.value),"destination_failure":format!("{:?}",failure.counterexample.destination_failure.condition)})
}

fn collect_rejected_connections(
    prepared: &c::PreparedCompositionInput<'_>,
    state: &SearchState,
    destination: &SlotContract,
    constraint: &c::SourceConstraint,
    fuel: usize,
    failures: &mut Vec<ConnectionFailure>,
) {
    if fuel == 0 {
        return;
    }
    for value in candidate_values(prepared, state, constraint) {
        let mut validator = prepared.validator();
        let Ok(projection) = effective_projection(prepared, state, &value) else {
            continue;
        };
        if let c::CompatibilityDecision::Incompatible(counterexample) =
            c::check_assignable_with_empty(
                &mut validator,
                prepared.empty_refs(),
                &projection.destination,
                destination,
                &prepared.input().bounds,
            )
        {
            failures.push(ConnectionFailure {
                value: Some(value),
                destination: destination.clone(),
                counterexample,
            });
        }
    }
    if !matches!(constraint, c::SourceConstraint::AnyCompatible) {
        return;
    }
    for rule in prepared
        .input()
        .invocation_domain
        .permitted_constructions
        .iter()
        .filter(|rule| rule.type_ref == destination.type_ref)
    {
        let Some(TypeShape::Product(product)) = c::resolved_shape(prepared.graph(), &rule.type_ref)
        else {
            continue;
        };
        for field in &product.fields {
            let field_constraint = rule
                .field_constraints
                .iter()
                .find(|constraint| constraint.field == field.wire_name)
                .map_or(&c::SourceConstraint::AnyCompatible, |constraint| {
                    &constraint.source
                });
            collect_rejected_connections(
                prepared,
                state,
                &field.slot,
                field_constraint,
                fuel - 1,
                failures,
            );
        }
    }
}

pub struct PreparedLibrary {
    pub encoded: Value,
    pub graph: necoherence::semantic_types::SemanticGraph,
    pub graph_digest: String,
    pub base_basis: Value,
    nodes_by_id: BTreeMap<String, usize>,
    defs_by_id: BTreeMap<String, usize>,
}

impl PreparedLibrary {
    pub fn new(library: &TypeSignatureLibrary) -> Result<Self> {
        let encoded: Value = input::parse(
            wire::encode_type_signatures(library)
                .map_err(failed)?
                .as_bytes(),
            "encoded type signature library",
        )?;
        let graph = admission::check_type_signatures(library).map_err(failed)?;
        let graph_digest = admission::canonical_digest(library).map_err(failed)?;
        let base = admission::signature_basis(library, None, &[]).map_err(failed)?;
        let base_basis: Value = input::parse(
            wire::encode_signature_basis(&base)
                .map_err(failed)?
                .as_bytes(),
            "base signature basis",
        )?;
        let nodes_by_id = encoded
            .get("nodes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
            .filter_map(|(idx, node)| {
                node.get("id")
                    .and_then(Value::as_str)
                    .map(|id| (id.to_owned(), idx))
            })
            .collect();
        let defs_by_id = encoded
            .get("definitions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
            .filter_map(|(idx, def)| {
                def.get("id")
                    .and_then(Value::as_str)
                    .map(|id| (id.to_owned(), idx))
            })
            .collect();
        Ok(Self {
            encoded,
            graph,
            graph_digest,
            base_basis,
            nodes_by_id,
            defs_by_id,
        })
    }

    pub fn node(&self, id: &str) -> Option<&Value> {
        self.nodes_by_id.get(id).and_then(|&idx| {
            self.encoded
                .get("nodes")
                .and_then(Value::as_array)?
                .get(idx)
        })
    }

    pub fn definition(&self, id: &str) -> Option<&Value> {
        self.defs_by_id.get(id).and_then(|&idx| {
            self.encoded
                .get("definitions")
                .and_then(Value::as_array)?
                .get(idx)
        })
    }
}

pub fn evaluate_problem(library: &TypeSignatureLibrary, problem: Value) -> Result<Value> {
    let prepared_lib = PreparedLibrary::new(library)?;
    evaluate_with(library, &prepared_lib, problem, None).map(|(value, _)| value)
}

pub fn evaluate_problem_with(
    library: &TypeSignatureLibrary,
    prepared_lib: &PreparedLibrary,
    problem: Value,
) -> Result<(
    Value,
    Option<(
        admission::CheckedSignatureGeneration,
        ExpectedSignatureBasis,
    )>,
)> {
    evaluate_with(library, prepared_lib, problem, None)
}

fn check_contracts(
    library: &TypeSignatureLibrary,
    prepared_lib: &PreparedLibrary,
    problem: &Value,
) -> Result<()> {
    let functions = field(problem, "problem", "signatures")?
        .as_array()
        .ok_or_else(|| missing("signatures", "function signatures"))?;
    for function in functions {
        let form = function.get("form").unwrap_or(&Value::Null);
        if form.get("tag").and_then(Value::as_str) != Some("Operation") {
            continue;
        }
        let id = form
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| missing("form", "operation DefinitionId"))?;
        let definition = library
            .definitions
            .iter()
            .find(|d| d.id == id)
            .ok_or_else(|| missing(id, "operation definition"))?;
        let SignatureDefinitionShape::Operation(base) = &definition.shape else {
            return Err(failed("operation definition shape"));
        };
        let inputs = function
            .get("inputs")
            .and_then(Value::as_array)
            .ok_or_else(|| missing(id, "operation inputs"))?
            .iter()
            .map(|p| json!({"id":p.get("id"),"contract":p.get("contract")}))
            .collect::<Vec<_>>();
        let mut outcomes = function
            .get("outcomes")
            .and_then(Value::as_array)
            .ok_or_else(|| missing(id, "cause-aware outcomes"))?
            .clone();
        for outcome in &mut outcomes {
            for port in outcome
                .get_mut("value_ports")
                .and_then(Value::as_array_mut)
                .ok_or_else(|| missing(id, "outcome ports"))?
            {
                if port
                    .get("resource_production")
                    .is_some_and(|value| *value != Value::Null)
                {
                    return Err(failed("unassociated operation value port"));
                }
                port.as_object_mut()
                    .ok_or_else(|| failed("output port object"))?
                    .remove("resource_production");
            }
        }
        let candidate_shape = json!({"tag":"Operation","value":{
            "effect":function.get("effect"),"inputs":inputs,"outcomes":outcomes
        }});
        if prepared_lib
            .definition(id)
            .is_some_and(|encoded_def| encoded_def.get("shape") == Some(&candidate_shape))
        {
            if !operation_extension_valid(base, base, library) {
                return Err(failed(
                    "base operation outcome changed or invalid extension",
                ));
            }
            continue;
        }
        let mut supplied_library = prepared_lib.encoded.clone();
        let supplied_definition = supplied_library
            .get_mut("definitions")
            .and_then(Value::as_array_mut)
            .and_then(|definitions| {
                definitions
                    .iter_mut()
                    .find(|value| value.get("id").and_then(Value::as_str) == Some(id))
            })
            .ok_or_else(|| missing(id, "encoded operation definition"))?;
        supplied_definition
            .as_object_mut()
            .ok_or_else(|| missing(id, "encoded operation definition object"))?
            .insert("shape".into(), candidate_shape);
        let supplied =
            wire::decode_type_signatures(&supplied_library.to_string()).map_err(failed)?;
        let Some(DefinitionInput {
            shape: SignatureDefinitionShape::Operation(contract),
            ..
        }) = supplied
            .definitions
            .iter()
            .find(|definition| definition.id == id)
        else {
            return Err(failed("decoded operation contract"));
        };
        if !operation_extension_valid(base, contract, library) {
            return Err(failed(
                "base operation outcome changed or invalid extension",
            ));
        }
    }
    Ok(())
}

fn evaluate_with(
    library: &TypeSignatureLibrary,
    prepared_lib: &PreparedLibrary,
    problem: Value,
    declaration: Option<&Declaration>,
) -> Result<(
    Value,
    Option<(
        admission::CheckedSignatureGeneration,
        ExpectedSignatureBasis,
    )>,
)> {
    check_contracts(library, prepared_lib, &problem)?;
    let graph = &prepared_lib.graph;
    let graph_digest = &prepared_lib.graph_digest;
    let problem_json =
        necoherence::exact_json::parse_json_text(&problem.to_string()).map_err(failed)?;
    let native = wire::decode_signature_problem(library, &problem_json).map_err(failed)?;
    let mut causes = Vec::new();
    let mut cause_bindings = Vec::new();
    for (index, function) in native.signatures.iter().enumerate() {
        let outcomes = problem
            .get("signatures")
            .and_then(Value::as_array)
            .and_then(|signatures| signatures.get(index))
            .and_then(|signature| signature.get("outcomes"))
            .and_then(Value::as_array)
            .ok_or_else(|| missing("outcomes", "cause-aware outcomes"))?
            .iter()
            .map(|outcome| {
                let id = outcome
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| missing("id", "outcome identity"))?;
                let parsed = cause(outcome.get("cause").unwrap_or(&Value::Null))?;
                cause_bindings.push(wire::CauseBinding {
                    function: function.reference.clone(),
                    outcome: c::OutcomeId(id.to_owned()),
                    cause: parsed.clone(),
                });
                Ok((c::OutcomeId(id.to_owned()), parsed))
            })
            .collect::<Result<Vec<_>>>()?;
        causes.push((function.reference.clone(), outcomes));
    }
    let prepared = wire::prepare_signature_composition(
        library,
        graph_digest,
        graph,
        native.clone(),
        &cause_bindings,
    )
    .map_err(failed)?;
    let connection = |failure: &ConnectionFailure| {
        let mut result = connection(library, failure);
        if let Some(declaration) = declaration {
            if let Some(object) = result.as_object_mut() {
                object.insert(
                    "source".into(),
                    json!(failure.value.as_ref().and_then(|value| declaration
                        .supplies
                        .iter()
                        .find(|(_, s)| s.matches(value))
                        .map(|(name, _)| name))),
                );
                object.insert(
                    "target".into(),
                    json!(declaration
                        .types
                        .iter()
                        .find(|(_, id)| id.as_str()
                            == failure.destination.type_ref.definition_name.as_ref())
                        .map(|(name, _)| name)),
                );
            }
        }
        result
    };
    let mut admitted_pair = None;
    let mut result = match composition_search::derive(&prepared).map_err(failed)? {
        CompositionDecision::Solved(checked, selection) => {
            let composition = document::signature_composition_from_native(
                library,
                &native,
                checked.raw(),
                &causes,
            )
            .map_err(failed)?;
            let entrypoints = vec![];
            let exchange = admission::assemble_signature_generation(
                library.clone(),
                Some(composition.clone()),
                entrypoints,
            )
            .map_err(failed)?;
            let basis = exchange.basis.clone();
            let expected_basis = ExpectedSignatureBasis::of_input(&exchange);
            let admitted =
                admission::admit_signature_generation(&expected_basis, exchange).map_err(failed)?;
            admitted_pair = Some((admitted, expected_basis.clone()));
            let states = match selection.as_ref() {
                SelectionEvidence::Unique { closure, .. } => Some(closure.nodes.len()),
                SelectionEvidence::AnyFeasible => None,
            };
            let composition_value: Value = input::parse(
                necoherence::semantic_codegen_runtime::encode_json(&composition)
                    .map_err(failed)?
                    .as_bytes(),
                "composition",
            )?;
            let plan_sha256 = input::digest(
                &crate::signature_exchange::canonical_bytes(
                    composition_value
                        .get("derivation")
                        .and_then(|derivation| derivation.get("plan"))
                        .unwrap_or(&Value::Null),
                ),
                false,
            );
            json!({"admission":"accepted","classification":"Solved","connection_failures":[],"witness":{"kind":"checked_composition","plan_sha256":plan_sha256,"initial_membership":checked.witness().initial_membership.len(),"resource_traces":checked.witness().resource_traces.len(),"selection_states":states},"composition":composition_value,"basis":input::parse::<Value>(wire::encode_signature_basis(&basis).map_err(failed)?.as_bytes(),"composition basis")?,"expected_basis":input::parse::<Value>(wire::encode_expected_signature_basis(&expected_basis).map_err(failed)?.as_bytes(),"expected composition basis")?})
        }
        CompositionDecision::Unreachable(checked) => {
            let witness = checked.witness();
            let mut connections = Vec::new();
            for node in &witness.nodes {
                let mut raw = Vec::new();
                for (_, function) in admissible_sites(&prepared, &node.state) {
                    for port in &function.inputs {
                        collect_rejected_connections(
                            &prepared,
                            &node.state,
                            &port.contract,
                            &port.source_constraint,
                            4,
                            &mut raw,
                        );
                    }
                }
                for output in &prepared.input().goal.outputs {
                    collect_rejected_connections(
                        &prepared,
                        &node.state,
                        &output.contract,
                        &output.source_constraint,
                        4,
                        &mut raw,
                    );
                }
                for failure in &raw {
                    let value = connection(failure);
                    if !connections.contains(&value) {
                        connections.push(value);
                    }
                }
            }
            json!({"admission":"accepted","classification":"Unreachable","connection_failures":connections,"witness":{"states":witness.nodes.len(),"root":0,"connection_failures":connections,"missing_supply":[]}})
        }
        CompositionDecision::Incomplete {
            evaluation,
            frontier,
            rejected_connections,
        } => {
            let obligations: Vec<String> = match evaluation {
                RefinementOutcome::Resolved(judgment) => judgment
                    .value
                    .iter()
                    .map(|obligation| format!("{obligation:?}"))
                    .collect(),
                RefinementOutcome::Residual { residuals, .. }
                | RefinementOutcome::Stopped { residuals, .. } => residuals
                    .iter()
                    .map(|obligation| format!("{obligation:?}"))
                    .collect(),
            };
            json!({"admission":"accepted","classification":"Incomplete","connection_failures":rejected_connections.iter().map(connection).collect::<Vec<_>>(),"witness":{"obligations":obligations,"frontier_states":frontier.len()}})
        }
        CompositionDecision::Ambiguous {
            candidates,
            canonical_plans,
        } => {
            let plan_digests: Vec<String> = canonical_plans
                .iter()
                .map(|plan| input::digest(plan.as_bytes(), false))
                .collect();
            json!({"admission":"accepted","classification":"Ambiguous","connection_failures":[],"witness":{"candidate_count":candidates.len(),"canonical_plan_count":canonical_plans.len(),"plan_sha256":plan_digests}})
        }
    };
    if let Some(object) = result.as_object_mut() {
        object.insert("problem".into(), problem);
        object.insert("remote_success".into(), json!("not_asserted"));
    }
    Ok((result, admitted_pair))
}

pub fn solve(product: &ProductSignature, declaration_path: &Path) -> Result<Value> {
    let bytes = input::read(declaration_path)?;
    let declaration: Declaration = input::parse(&bytes, "solver declaration")?;
    let revision = input::digest(&bytes, false);
    for (name, id) in &declaration.types {
        if !product.signature_library.nodes.iter().any(|n| n.id == *id) {
            return Err(missing(name, "resolved TypeId"));
        }
    }
    let prepared_lib = PreparedLibrary::new(&product.signature_library)?;
    let mut observed = BTreeMap::new();
    for problem in &declaration.problems {
        if observed.contains_key(&problem.identity) {
            return Err(Failure::new(
                &problem.identity,
                Condition::DuplicateIdentity,
                "one solver problem",
                "duplicate",
            ));
        }
        let composition =
            composition(&product.signature_library, &declaration, problem, &revision)?;
        let mapping = json!({
            "signatures": composition.get("signatures").and_then(Value::as_array).map(Vec::len),
            "sites": composition.get("invocation_domain").and_then(|domain| domain.get("sites")).and_then(Value::as_array).map(Vec::len),
            "initials": problem.initials,
            "bindings": problem.bindings,
            "projections": declaration.projections.len(),
            "constructions": declaration.constructions.len(),
            "failure_embeddings": composition.get("goal").and_then(|goal| goal.get("failures")).and_then(Value::as_array).map(Vec::len),
            "selection_policy": problem.selection_policy,
            "max_expanded_states": composition.get("bounds").and_then(|bounds| bounds.get("max_expanded_states")),
            "problem_input_sha256": input::digest(&crate::signature_exchange::canonical_bytes(&composition), false)
        });
        let (mut result, _) = evaluate_with(
            &product.signature_library,
            &prepared_lib,
            composition,
            Some(&declaration),
        )?;
        if let Some(object) = result.as_object_mut() {
            object.insert("mapping".into(), mapping);
        }
        observed.insert(problem.identity.clone(), result);
    }
    Ok(
        json!({"status":"observed","declaration_sha256":revision,"product":product.report()?,"observed":observed}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use neco_atproto_adapter::{content_digest, translate, SourceDocument};

    fn fixture() -> (TypeSignatureLibrary, Value) {
        let profile = crate::preset::load(&crate::preset::default_root()).unwrap();
        let bytes = br#"{"lexicon":1,"id":"com.example.contracts","description":"two definitions","defs":{"main":{"type":"query","description":"operation","output":{"encoding":"application/json","schema":{"type":"object","properties":{"flag":{"type":"boolean"}}}}},"truth":{"type":"boolean","description":"unrelated value"}}}"#.to_vec();
        let source = SourceDocument {
            repository: "original-source-case".into(),
            revision: "1".into(),
            path: "contracts.json".into(),
            content_digest: content_digest(&bytes),
            expected_identity: "com.example.contracts".into(),
            bytes,
        };
        let library = translate("composition-contracts", "1", &[source], profile.profile())
            .unwrap()
            .library;
        let declaration: Declaration = serde_json::from_value(json!({
            "identity":"composition-contracts",
            "types":{"truth":"com.example.contracts#truth@/defs/truth"},
            "supplies":{},
            "initial_types":{"initial":"truth"},
            "operations":[{"site":"read","definition":"com.example.contracts","input":"truth"}],
            "projections":[],
            "constructions":[],
            "goal":{"type":"truth","source":{"kind":"initial","input":"initial","path":[]}},
            "problems":[]
        }))
        .unwrap();
        let problem = Problem {
            identity: "direct".into(),
            initials: vec!["initial".into()],
            bindings: BTreeMap::new(),
            selection_policy: "AnyFeasible".into(),
            max_expanded_states: Some(16),
        };
        let wire = composition(&library, &declaration, &problem, "1").unwrap();
        (library, wire)
    }

    #[test]
    fn contract_decoding_preserves_other_definitions_and_their_metadata() {
        let (library, mut problem) = fixture();
        let original = wire::encode_type_signatures(&library).unwrap();
        assert_eq!(library.definitions.len(), 2);
        assert!(library.groups[0]
            .members
            .contains(&"com.example.contracts#truth".into()));
        assert!(library.annotations.iter().any(|value| {
            value.target == AnnotationTarget::Definition("com.example.contracts#truth".into())
        }));
        check_library(&library).unwrap();
        let prepared_lib = PreparedLibrary::new(&library).unwrap();
        check_contracts(&library, &prepared_lib, &problem).unwrap();
        assert_eq!(wire::encode_type_signatures(&library).unwrap(), original);
        problem["signatures"][0]["effect"] = json!({"tag":"DataOnly"});
        assert!(check_contracts(&library, &prepared_lib, &problem).is_err());
    }

    #[test]
    fn solved_composition_saves_independent_basis_and_rejects_another_valid_coordinate() {
        let (library, problem) = fixture();
        let result = evaluate_problem(&library, problem.clone()).unwrap();
        assert_eq!(result["classification"], "Solved");
        assert_eq!(result["admission"], "accepted");
        let composition =
            necoherence::exact_json::parse_json_text(&result["composition"].to_string()).unwrap();
        let entrypoints = vec![];
        let basis = admission::signature_basis(&library, Some(&composition), &entrypoints).unwrap();
        let saved = wire::decode_signature_basis(&result["basis"].to_string()).unwrap();
        assert_eq!(saved, basis);
        let exchange = admission::assemble_signature_generation(
            library.clone(),
            Some(composition),
            entrypoints.clone(),
        )
        .unwrap();
        assert_eq!(exchange.basis, basis);
        let expected = ExpectedSignatureBasis::of_input(&exchange);
        admission::admit_signature_generation(&expected, exchange).unwrap();
        let mut other_problem = problem;
        other_problem["bounds"]["max_expanded_states"] = json!("17");
        let other_result = evaluate_problem(&library, other_problem).unwrap();
        assert_eq!(other_result["classification"], "Solved");
        let different =
            necoherence::exact_json::parse_json_text(&other_result["composition"].to_string())
                .unwrap();
        let other_basis =
            admission::signature_basis(&library, Some(&different), &entrypoints).unwrap();
        assert_ne!(basis.problem_sha256, other_basis.problem_sha256);
        let other = admission::assemble_signature_generation(library, Some(different), entrypoints)
            .unwrap();
        let other_expected = ExpectedSignatureBasis::of_input(&other);
        admission::admit_signature_generation(&other_expected, other.clone()).unwrap();
        assert!(admission::admit_signature_generation(&expected, other).is_err());
    }

    #[test]
    fn generator_index_failure_names_condition() {
        use std::error::Error;

        let schema_failure = definition_schema(
            &json!({"id": "com.example.contracts"}),
            "com.example.contracts",
        )
        .unwrap_err();
        assert!(matches!(schema_failure.condition, Condition::MissingField));
        assert_eq!(schema_failure.expected, "shape");
        assert!(schema_failure.source().is_none());
        assert!(schema_failure.to_string().contains("MissingField"));

        let (library, mut problem) = fixture();
        problem.as_object_mut().unwrap().remove("signatures");
        let failure = evaluate_problem(&library, problem).unwrap_err();
        assert!(matches!(failure.condition, Condition::MissingField));
        assert_eq!(failure.expected, "signatures");
        assert!(failure.source().is_none());
    }
}
