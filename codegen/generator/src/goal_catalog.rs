use crate::{
    failure::{Condition, Failure, Result},
    input,
    signature_exchange::failed,
    solve,
};
use necoherence::{semantic_exchange as wire, type_signatures::TypeSignatureLibrary};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

fn require_text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| Failure::new(key, Condition::Schema, "catalog string", value.clone()))
}
fn absent(identity: &str, kind: &str) -> Failure {
    Failure::new(identity, Condition::MissingIdentity, kind, "absent")
}
fn path(fields: &[String]) -> Value {
    json!(fields
        .iter()
        .map(|field| json!({"tag":"Field","value":field}))
        .collect::<Vec<_>>())
}
fn slot(identity: &str) -> Value {
    json!({"type_id":identity,"required":true,"nullable":false})
}
fn initial(id: &str) -> Value {
    json!({"tag":"InitialOnly","fields":{"input":id,"path":[]}})
}
fn produced(site: &str, fields: &[String]) -> Value {
    json!({"tag":"ProducedBy","fields":{"site":site,"outcome":"success","port":"output","path":path(fields)}})
}

pub fn derive_catalog(declaration: &Value, selection: &Value) -> Result<Value> {
    let spec = declaration.get("goal_catalog").unwrap_or(&Value::Null);
    let excluded: BTreeSet<_> = spec
        .get("defaults")
        .and_then(|defaults| defaults.get("exclude"))
        .and_then(Value::as_array)
        .ok_or_else(|| absent("exclude", "default exclusions"))?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| absent("exclude", "operation identity"))
        })
        .collect::<Result<_>>()?;
    let rows = selection
        .get("operations")
        .and_then(Value::as_array)
        .ok_or_else(|| absent("operations", "SDK selection"))?;
    let mut identities = BTreeSet::new();
    let mut recipes = BTreeMap::new();
    for row in rows {
        let identity = require_text(row, "identity")?;
        if !identities.insert(identity) {
            return Err(Failure::new(
                identity,
                Condition::DuplicateIdentity,
                "one SDK operation",
                "duplicate",
            ));
        }
        if excluded.contains(identity) {
            continue;
        }
        let recipe = format!("{identity}.default");
        let effect = spec
            .get("credential_effects")
            .and_then(|effects| effects.get(identity))
            .and_then(Value::as_str)
            .unwrap_or("none");
        recipes.insert(recipe.clone(),json!({"goal":identity,"id":recipe,"sites":[{"id":"operation","operation":identity}],"return":{"site":"operation","path":[]},"effects":{"operation":effect}}));
    }
    for identity in &excluded {
        if !identities.contains(identity) {
            return Err(absent(identity, "excluded SDK operation"));
        }
    }
    for recipe in spec
        .get("recipes")
        .and_then(Value::as_array)
        .ok_or_else(|| absent("recipes", "composite declaration"))?
    {
        let id = require_text(recipe, "id")?;
        require_text(recipe, "goal")?;
        let mut sites = BTreeSet::new();
        for site in recipe
            .get("sites")
            .and_then(Value::as_array)
            .ok_or_else(|| absent(id, "recipe sites"))?
        {
            let sid = require_text(site, "id")?;
            let operation = require_text(site, "operation")?;
            if !sites.insert(sid) {
                return Err(Failure::new(
                    id,
                    Condition::DuplicateIdentity,
                    "unique site",
                    site.clone(),
                ));
            }
            if !identities.contains(operation) {
                return Err(absent(operation, "selected SDK operation"));
            }
        }
        let returned = require_text(recipe.get("return").unwrap_or(&Value::Null), "site")?;
        if !sites.contains(returned) {
            return Err(absent(returned, "return site"));
        }
        if recipes.insert(id.into(), recipe.clone()).is_some() {
            return Err(Failure::new(
                id,
                Condition::DuplicateIdentity,
                "one recipe",
                "duplicate",
            ));
        }
    }
    let goals: BTreeSet<_> = recipes
        .values()
        .filter_map(|recipe| recipe.get("goal").and_then(Value::as_str))
        .collect();
    Ok(
        json!({"identity":spec.get("identity"),"goals":goals,"recipes":recipes.into_values().collect::<Vec<_>>() }),
    )
}
fn resolve_shape<'a>(prepared: &'a solve::PreparedLibrary, id: &str) -> Result<&'a Value> {
    let mut current = id;
    let mut seen = BTreeSet::new();
    loop {
        if !seen.insert(current) {
            return Err(Failure::new(
                id,
                Condition::Schema,
                "acyclic alias",
                current,
            ));
        }
        let node = prepared
            .node(current)
            .ok_or_else(|| absent(current, "TypeId"))?;
        let shape = node.get("shape").unwrap_or(&Value::Null);
        if shape.get("tag").and_then(Value::as_str) == Some("Alias") {
            current = shape
                .get("fields")
                .and_then(|fields| fields.get("target"))
                .and_then(Value::as_str)
                .ok_or_else(|| absent(current, "alias target"))?;
        } else {
            return Ok(shape);
        }
    }
}
fn projected_type(
    prepared: &solve::PreparedLibrary,
    id: &str,
    fields: &[String],
) -> Result<String> {
    let mut current = id.to_owned();
    for field in fields {
        let shape = resolve_shape(prepared, &current)?;
        let member = shape
            .get("value")
            .and_then(|value| value.get("fields"))
            .and_then(Value::as_array)
            .and_then(|members| {
                members.iter().find(|member| {
                    member.get("wire_name").and_then(Value::as_str) == Some(field.as_str())
                })
            })
            .ok_or_else(|| {
                Failure::new(
                    &current,
                    Condition::Schema,
                    "declared projection field",
                    field.as_str(),
                )
            })?;
        current = require_text(member.get("slot").unwrap_or(&Value::Null), "type_id")?.into();
    }
    Ok(current)
}
fn operation<'a>(prepared: &'a solve::PreparedLibrary, identity: &str) -> Result<&'a Value> {
    let definition = prepared
        .definition(identity)
        .ok_or_else(|| absent(identity, "operation DefinitionId"))?;
    if definition
        .get("shape")
        .and_then(|shape| shape.get("tag"))
        .and_then(Value::as_str)
        != Some("Operation")
    {
        return Err(Failure::new(
            identity,
            Condition::Schema,
            "OperationContract",
            definition.clone(),
        ));
    }
    Ok(definition)
}
fn output_type(prepared: &solve::PreparedLibrary, identity: &str) -> Result<String> {
    let definition = operation(prepared, identity)?;
    definition
        .get("shape")
        .and_then(|shape| shape.get("value"))
        .and_then(|value| value.get("outcomes"))
        .and_then(Value::as_array)
        .and_then(|values| {
            values
                .iter()
                .find(|value| value.get("id").and_then(Value::as_str) == Some("success"))
        })
        .and_then(|value| value.get("value_ports"))
        .and_then(Value::as_array)
        .and_then(|ports| {
            ports
                .iter()
                .find(|port| port.get("id").and_then(Value::as_str) == Some("output"))
        })
        .and_then(|port| port.get("contract"))
        .and_then(|contract| contract.get("type_id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| absent(identity, "success output TypeId"))
}
pub fn problem(library: &TypeSignatureLibrary, recipe: &Value) -> Result<(Value, Value)> {
    let prepared = solve::PreparedLibrary::new(library)?;
    problem_with(library, &prepared, recipe)
}
pub fn problem_with(
    library: &TypeSignatureLibrary,
    prepared: &solve::PreparedLibrary,
    recipe: &Value,
) -> Result<(Value, Value)> {
    let basis = &prepared.base_basis;
    let id = require_text(recipe, "id")?;
    let sites = recipe
        .get("sites")
        .and_then(Value::as_array)
        .ok_or_else(|| absent(id, "sites"))?;
    let site_operations: BTreeMap<_, _> = sites
        .iter()
        .map(|site| {
            Ok((
                require_text(site, "id")?.to_owned(),
                require_text(site, "operation")?.to_owned(),
            ))
        })
        .collect::<Result<_>>()?;
    let mut functions = Vec::new();
    let mut invocations = Vec::new();
    let mut inputs = Vec::new();
    let mut arguments = Vec::new();
    let mut failures = Vec::new();
    let mut projections = Vec::new();
    let mut constructions = Vec::new();
    let mut metadata_sites = Vec::new();
    for site in sites {
        let sid = require_text(site, "id")?;
        let oid = require_text(site, "operation")?;
        let definition = operation(prepared, oid)?;
        let contract = definition
            .get("shape")
            .and_then(|shape| shape.get("value"))
            .unwrap_or(&Value::Null);
        let reference = json!({"identity":definition.get("wire_identity"),"revision":library.revision,"content_digest":basis.get("graph_sha256")});
        let mut ports = Vec::new();
        let mut metadata_ports = Vec::new();
        for port in contract
            .get("inputs")
            .and_then(Value::as_array)
            .ok_or_else(|| absent(oid, "input ports"))?
        {
            let pid = require_text(port, "id")?;
            let port_contract = port.get("contract").unwrap_or(&Value::Null);
            let tid = require_text(port_contract, "type_id")?;
            let aid = format!("{sid}.{pid}");
            let binding = site
                .get("ports")
                .and_then(|ports| ports.get(pid))
                .unwrap_or(&Value::Null);
            let constraint = if resolve_shape(prepared, tid)?
                .get("tag")
                .and_then(Value::as_str)
                == Some("Unit")
            {
                inputs.push(json!({"id":aid,"contract":port_contract,"source":{"tag":"SuppliedValue","value":{"tag":"Present","value":{"tag":"Null"}}},"resource":null}));
                initial(&aid)
            } else if let Some(fields) = binding.get("construct").and_then(Value::as_object) {
                let mut field_constraints = Vec::new();
                for (field, source) in fields {
                    let constraint = if let Some(input) =
                        source.get("initial").and_then(Value::as_str)
                    {
                        let from = source
                            .get("type_from")
                            .and_then(Value::as_array)
                            .ok_or_else(|| absent(input, "initial source type reference"))?;
                        let from_op = from
                            .first()
                            .and_then(Value::as_str)
                            .ok_or_else(|| absent(input, "source operation"))?;
                        let from_output = from
                            .get(1)
                            .and_then(Value::as_str)
                            .ok_or_else(|| absent(input, "source success output"))?;
                        if from_output != "output" {
                            return Err(Failure::new(
                                input,
                                Condition::Schema,
                                "source success output",
                                from_output,
                            ));
                        }
                        let field_path = from
                            .iter()
                            .skip(2)
                            .map(|value| {
                                value
                                    .as_str()
                                    .map(str::to_owned)
                                    .ok_or_else(|| absent(input, "source field"))
                            })
                            .collect::<Result<Vec<_>>>()?;
                        let source_type = projected_type(
                            prepared,
                            &output_type(prepared, from_op)?,
                            &field_path,
                        )?;
                        if !inputs
                            .iter()
                            .any(|value| value.get("id").and_then(Value::as_str) == Some(input))
                        {
                            inputs.push(json!({"id":input,"contract":slot(&source_type),"source":{"tag":"Argument"},"resource":null}));
                            arguments.push(json!({"id":input,"type_id":source_type,"kind":"SelectedSessionDid"}));
                        }
                        initial(input)
                    } else {
                        let producer = require_text(source, "site")?;
                        let fields: Vec<String> = serde_json::from_value(
                            source.get("path").cloned().unwrap_or(Value::Null),
                        )
                        .map_err(failed)?;
                        let producer_operation = site_operations
                            .get(producer)
                            .ok_or_else(|| absent(producer, "produced site"))?;
                        let source_type = output_type(prepared, producer_operation)?;
                        projected_type(prepared, &source_type, &fields)?;
                        let projection = json!({"source_type":source_type,"path":path(&fields)});
                        if !projections.contains(&projection) {
                            projections.push(projection)
                        }
                        produced(producer, &fields)
                    };
                    field_constraints.push(
                        json!({"field":field,"source":constraint,"presence":{"tag":"Required"}}),
                    );
                }
                constructions.push(json!({"identity":format!("{id}:{aid}"),"type_id":tid,"nested_fields":[],"field_constraints":field_constraints}));
                json!({"tag":"AnyCompatible"})
            } else {
                inputs.push(json!({"id":aid,"contract":port_contract,"source":{"tag":"Argument"},"resource":null}));
                arguments.push(json!({"id":aid,"type_id":tid,"kind":"Native","ownership":recipe.get("input_ownership").and_then(|ownership|ownership.get(&aid))}));
                initial(&aid)
            };
            ports.push(json!({"id":pid,"contract":port_contract,"source_constraint":constraint,"resource_requirement":null}));
            metadata_ports.push(
                json!({"id":pid,"type_id":tid,"kind":resolve_shape(prepared,tid)?.get("tag")}),
            );
        }
        let mut outcomes = contract
            .get("outcomes")
            .and_then(Value::as_array)
            .ok_or_else(|| absent(oid, "outcomes"))?
            .clone();
        for outcome in &mut outcomes {
            for port in outcome
                .get_mut("value_ports")
                .and_then(Value::as_array_mut)
                .ok_or_else(|| absent(oid, "output ports"))?
            {
                port.as_object_mut()
                    .ok_or_else(|| absent(oid, "output port object"))?
                    .insert("resource_production".into(), Value::Null);
            }
            if outcome
                .get("form")
                .and_then(|form| form.get("tag"))
                .and_then(Value::as_str)
                == Some("DeclaredFailure")
                && outcome
                    .get("cause")
                    .and_then(|cause| cause.get("tag"))
                    .and_then(Value::as_str)
                    == Some("ValueContract")
            {
                for port in outcome
                    .get("value_ports")
                    .and_then(Value::as_array)
                    .ok_or_else(|| absent(oid, "declared failure ports"))?
                {
                    let outcome_id = outcome.get("id").and_then(Value::as_str).unwrap_or("");
                    let port_id = port.get("id").and_then(Value::as_str).unwrap_or("");
                    failures.push(json!({"id":format!("{sid}:{outcome_id}:{port_id}"),"origin":{"tag":"Function","fields":{"function":reference,"outcome":outcome.get("id")}},"contract":port.get("contract"),"final_resources":[]}));
                }
            }
        }
        functions.push(json!({"reference":reference,"form":{"tag":"Operation","value":oid},"effect":contract.get("effect"),"inputs":ports,"outcomes":outcomes,"resource_inputs":[],"assumption_ref":format!("{id}:{sid}"),"handles_failure":null}));
        invocations.push(json!({"id":sid,"function":reference}));
        metadata_sites.push(json!({"id":sid,"operation":oid,"inputs":metadata_ports,"output":output_type(prepared,oid)?,"effect":recipe.get("effects").and_then(|effects|effects.get(sid))}));
    }
    let recipe_return = recipe.get("return").unwrap_or(&Value::Null);
    let returned = require_text(recipe_return, "site")?;
    let fields: Vec<String> =
        serde_json::from_value(recipe_return.get("path").cloned().unwrap_or(Value::Null))
            .map_err(failed)?;
    let returned_operation = site_operations
        .get(returned)
        .ok_or_else(|| absent(returned, "return site"))?;
    let source_type = output_type(prepared, returned_operation)?;
    let returned_type = projected_type(prepared, &source_type, &fields)?;
    if !fields.is_empty() {
        let projection = json!({"source_type":source_type,"path":path(&fields)});
        if !projections.contains(&projection) {
            projections.push(projection)
        }
    }
    let problem = json!({"identity":id,"revision":library.revision,"basis":basis,"signatures":functions,"initial_inputs":inputs,"initial_resources":[],"goal":{"outputs":[{"id":"output","contract":slot(&returned_type),"source_constraint":produced(returned,&fields)}],"failures":failures,"final_resources":[]},"invocation_domain":{"identity":id,"revision":library.revision,"sites":invocations,"permitted_projections":projections,"permitted_constructions":constructions,"permitted_transforms":[],"guards":[]},"allowed_effects":[{"tag":"HttpRequestResponse"}],"explicit_order":recipe.get("explicit_order").and_then(Value::as_array).cloned().unwrap_or_default(),"selection_policy":{"tag":"RequireUnique"},"bounds":solve::bounds_json(&necoherence::semantic_composition::SearchBounds::default())?});
    let metadata = json!({"goal":recipe.get("goal"),"id":id,"arguments":arguments,"sites":metadata_sites,"return_type":returned_type,"return_source":{"site":returned,"outcome":"success","port":"output","path":fields},"input_ownership":recipe.get("input_ownership")});
    Ok((problem, metadata))
}
pub fn render_catalog(
    library: &TypeSignatureLibrary,
    output: &Path,
    only: Option<&str>,
    metadata_only: bool,
) -> Result<Value> {
    let declaration: Value = input::parse(
        include_bytes!("../declarations/solver.json"),
        "solver declaration",
    )?;
    let selection: Value = input::parse(
        include_bytes!("../declarations/sdk-selection.json"),
        "SDK selection",
    )?;
    let catalog = derive_catalog(&declaration, &selection)?;
    let prepared_lib = solve::PreparedLibrary::new(library)?;
    std::fs::create_dir_all(output).map_err(failed)?;
    let selected: Vec<(usize, &Value)> = catalog
        .get("recipes")
        .and_then(Value::as_array)
        .ok_or_else(|| absent("recipes", "catalog"))?
        .iter()
        .enumerate()
        .filter(|(_, recipe)| {
            only.is_none_or(|only| recipe.get("id").and_then(Value::as_str) == Some(only))
        })
        .collect();
    if selected.is_empty() {
        return Err(absent(
            only.unwrap_or("catalog"),
            "selected executable recipe",
        ));
    }
    let results: Vec<Value> = if metadata_only || selected.len() <= 1 {
        let mut out = Vec::with_capacity(selected.len());
        for (index, recipe) in selected {
            out.push(render_one_recipe(
                library,
                &prepared_lib,
                output,
                index,
                recipe,
                metadata_only,
            )?);
        }
        out
    } else {
        let cursor = std::sync::atomic::AtomicUsize::new(0);
        let collected: std::sync::Mutex<Vec<(usize, Value)>> = std::sync::Mutex::new(Vec::new());
        let first_err: std::sync::Mutex<Option<Failure>> = std::sync::Mutex::new(None);
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 4)
            .min(selected.len());
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    if first_err.lock().map(|e| e.is_some()).unwrap_or(true) {
                        break;
                    }
                    let pos = cursor.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&(index, recipe)) = selected.get(pos) else {
                        break;
                    };
                    match render_one_recipe(library, &prepared_lib, output, index, recipe, false) {
                        Ok(meta) => {
                            if let Ok(mut guard) = collected.lock() {
                                guard.push((pos, meta));
                            }
                        }
                        Err(err) => {
                            if let Ok(mut guard) = first_err.lock() {
                                if guard.is_none() {
                                    *guard = Some(err);
                                }
                            }
                            break;
                        }
                    }
                });
            }
        });
        if let Some(err) = first_err.into_inner().map_err(failed)? {
            return Err(err);
        }
        let mut rows = collected.into_inner().map_err(failed)?;
        rows.sort_by_key(|(pos, _)| *pos);
        rows.into_iter().map(|(_, meta)| meta).collect()
    };
    let result = json!({"identity":catalog.get("identity"),"goals":catalog.get("goals"),"recipes":results,"selection_sha256":input::digest(include_bytes!("../declarations/sdk-selection.json"),false),"solver_sha256":input::digest(include_bytes!("../declarations/solver.json"),false)});
    std::fs::write(
        output.join("catalog.json"),
        serde_json::to_vec_pretty(&result).map_err(failed)?,
    )
    .map_err(failed)?;
    Ok(result)
}

fn render_one_recipe(
    library: &TypeSignatureLibrary,
    prepared_lib: &solve::PreparedLibrary,
    output: &Path,
    index: usize,
    recipe: &Value,
    metadata_only: bool,
) -> Result<Value> {
    let id = require_text(recipe, "id")?;
    let (problem, mut metadata) = problem_with(library, prepared_lib, recipe)?;
    if metadata_only {
        if let Some(object) = metadata.as_object_mut() {
            object.insert("module".into(), json!(format!("recipe_{index}")));
        }
        return Ok(metadata);
    }
    let (checked, admitted_pair) = solve::evaluate_problem_with(library, prepared_lib, problem)?;
    if checked.get("classification").and_then(Value::as_str) != Some("Solved") {
        return Err(Failure::new(
            id,
            Condition::Schema,
            "solved executable recipe",
            checked,
        ));
    }
    let (admitted, expected) =
        admitted_pair.ok_or_else(|| failed("admitted recipe composition absent"))?;
    admitted
        .prepare_admission()
        .map_err(failed)?
        .ok_or_else(|| failed("admitted recipe composition absent"))?;
    let composition = checked.get("composition").cloned().unwrap_or(Value::Null);
    let composition_bytes = crate::signature_exchange::canonical_bytes(&composition);
    let stem = format!("recipe_{index}");
    std::fs::write(
        output.join(format!("{stem}.composition.json")),
        &composition_bytes,
    )
    .map_err(failed)?;
    std::fs::write(
        output.join(format!("{stem}.basis.json")),
        wire::encode_signature_basis(&expected.basis).map_err(failed)?,
    )
    .map_err(failed)?;
    std::fs::write(
        output.join(format!("{stem}.expected-basis.json")),
        wire::encode_expected_signature_basis(&expected).map_err(failed)?,
    )
    .map_err(failed)?;
    if let Some(object) = metadata.as_object_mut() {
        object.insert("module".into(), json!(stem));
        object.insert(
            "basis".into(),
            checked.get("basis").cloned().unwrap_or(Value::Null),
        );
        object.insert(
            "expected_basis".into(),
            checked
                .get("expected_basis")
                .cloned()
                .unwrap_or(Value::Null),
        );
        object.insert(
            "composition_sha256".into(),
            json!(input::digest(&composition_bytes, false)),
        );
    }
    Ok(metadata)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn inputs() -> (Value, Value) {
        (
            serde_json::from_slice(include_bytes!("../declarations/solver.json")).unwrap(),
            serde_json::from_slice(include_bytes!("../declarations/sdk-selection.json")).unwrap(),
        )
    }
    #[test]
    fn goal_catalog_exact_derived_sets_and_probe_separation() {
        let (d, s) = inputs();
        let catalog = derive_catalog(&d, &s).unwrap();
        let goals: BTreeSet<_> = catalog["goals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let mut expected: BTreeSet<_> = s["operations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["identity"].as_str().unwrap())
            .filter(|id| {
                !d["goal_catalog"]["defaults"]["exclude"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == id)
            })
            .collect();
        for recipe in d["goal_catalog"]["recipes"].as_array().unwrap() {
            expected.insert(recipe["goal"].as_str().unwrap());
        }
        assert_eq!(goals, expected);
        assert_eq!(goals.len(), 64);
        assert_eq!(catalog["recipes"].as_array().unwrap().len(), 66);
        assert!(!goals.contains("S1"));
        assert_eq!(d["problems"].as_array().unwrap().len(), 5);
    }
    #[test]
    fn goal_catalog_determinism_and_reference_mutations() {
        let (d, s) = inputs();
        assert_eq!(
            derive_catalog(&d, &s).unwrap(),
            derive_catalog(&d, &s).unwrap()
        );
        let mut duplicate = s.clone();
        let first = duplicate["operations"][0].clone();
        duplicate["operations"].as_array_mut().unwrap().push(first);
        assert!(derive_catalog(&d, &duplicate).is_err());
        let mut missing = d.clone();
        missing["goal_catalog"]["recipes"][0]["sites"][0]["operation"] = json!("absent.reference");
        let error = derive_catalog(&missing, &s).unwrap_err();
        assert!(matches!(error.condition, Condition::MissingIdentity));
        let mut mutation = d.clone();
        mutation["goal_catalog"]["recipes"][0]["effects"]["profile"] = json!("changed-role");
        let a = derive_catalog(&d, &s).unwrap();
        let b = derive_catalog(&mutation, &s).unwrap();
        let changed = a["recipes"]
            .as_array()
            .unwrap()
            .iter()
            .zip(b["recipes"].as_array().unwrap())
            .filter(|(a, b)| a != b)
            .count();
        assert_eq!(changed, 1);
    }
    #[test]
    #[ignore = "Requires exact admitted library via ATPROTO_GOAL_SIGNATURE_INPUT"]
    fn goal_catalog_real_initial_type_reference_admission() {
        let input =
            std::env::var_os("ATPROTO_GOAL_SIGNATURE_INPUT").expect("exact admitted library input");
        let library =
            wire::decode_type_signatures(&std::fs::read_to_string(input).unwrap()).unwrap();
        let (declaration, selection) = inputs();
        let catalog = derive_catalog(&declaration, &selection).unwrap();
        let recipe = catalog["recipes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|recipe| recipe["id"] == "profile.current.with-session")
            .unwrap();
        let valid = super::problem(&library, recipe).unwrap();
        for reference in [
            json!([]),
            json!(["com.atproto.server.createSession"]),
            json!([null, "output", "did"]),
            json!(["com.atproto.server.createSession", null, "did"]),
            json!(["com.atproto.server.createSession", "failure", "did"]),
            json!(["com.atproto.server.createSession", "output", null]),
        ] {
            let mut mutation = recipe.clone();
            mutation["sites"][0]["ports"]["params"]["construct"]["actor"]["type_from"] =
                reference.clone();
            let result = std::panic::catch_unwind(|| super::problem(&library, &mutation));
            assert!(result.is_ok(), "reference panicked: {reference}");
            let failure = result.unwrap().expect_err("invalid type reference");
            assert!(matches!(
                failure.condition,
                Condition::MissingIdentity | Condition::Schema
            ));
        }
        assert_eq!(super::problem(&library, recipe).unwrap(), valid);
    }
    #[test]
    #[ignore = "Requires exact admitted library via ATPROTO_GOAL_SIGNATURE_INPUT"]
    fn goal_catalog_real_profile_problem_preserves_native_ports_and_supplied_unit() {
        let input =
            std::env::var_os("ATPROTO_GOAL_SIGNATURE_INPUT").expect("exact admitted library input");
        let library =
            wire::decode_type_signatures(&std::fs::read_to_string(input).unwrap()).unwrap();
        let (declaration, selection) = inputs();
        let catalog = derive_catalog(&declaration, &selection).unwrap();
        let recipe = catalog["recipes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|recipe| recipe["id"] == "profile.current.with-session")
            .unwrap();
        let (problem, metadata) = super::problem(&library, recipe).unwrap();
        assert_eq!(
            problem["invocation_domain"]["sites"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            metadata["sites"][0]["operation"],
            "app.bsky.actor.getProfile"
        );
        let unit = problem["initial_inputs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|input| input["id"] == "profile.input")
            .unwrap();
        assert_eq!(
            unit["source"],
            json!({"tag":"SuppliedValue","value":{"tag":"Present","value":{"tag":"Null"}}})
        );
        assert_eq!(metadata["arguments"][0]["id"], "selected-did");
        assert_eq!(
            problem["invocation_domain"]["permitted_constructions"][0]["field_constraints"][0]
                ["field"],
            "actor"
        );
        assert_eq!(
            problem["goal"]["outputs"][0]["source_constraint"]["fields"]["site"],
            "profile"
        );
        assert_eq!(
            problem["bounds"]["max_sample_length"],
            necoherence::semantic_composition::SearchBounds::default()
                .max_sample_length
                .to_string()
        );
        if let Some(output) = std::env::var_os("ATPROTO_GOAL_PROBLEM_OUTPUT") {
            std::fs::write(output, serde_json::to_vec_pretty(&problem).unwrap()).unwrap();
        }
    }
    #[test]
    #[ignore = "Requires exact admitted library via ATPROTO_GOAL_SIGNATURE_INPUT"]
    fn goal_catalog_real_video_orders_credential_sites_and_rejects_cycle_and_type_change() {
        let input =
            std::env::var_os("ATPROTO_GOAL_SIGNATURE_INPUT").expect("exact admitted library input");
        let library =
            wire::decode_type_signatures(&std::fs::read_to_string(input).unwrap()).unwrap();
        let (declaration, selection) = inputs();
        let catalog = derive_catalog(&declaration, &selection).unwrap();
        let recipe = catalog["recipes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|recipe| recipe["id"] == "video.upload.status")
            .unwrap();
        let (problem, _) = super::problem(&library, recipe).unwrap();
        assert_eq!(
            problem["explicit_order"],
            json!([["login", "service-auth"], ["service-auth", "upload"]])
        );
        let mut cyclic = problem.clone();
        cyclic["explicit_order"]
            .as_array_mut()
            .unwrap()
            .push(json!(["upload", "login"]));
        if let Ok(result) = solve::evaluate_problem(&library, cyclic) {
            assert_ne!(result["classification"], "Solved");
        }
        let mut invalid = problem;
        invalid["signatures"][0]["inputs"][0]["contract"]["type_id"] = json!("absent.type");
        assert!(solve::evaluate_problem(&library, invalid).is_err());
    }
}
