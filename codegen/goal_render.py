import gzip
import json
import re
from collections import Counter
from pathlib import Path

from sdk_render import native_sdk_bindings

CATALOG_REF_KEY = "$catalog_ref"


def ident(value):
    return re.sub(r"[^A-Za-z0-9_]", "_", value)


def variant(value):
    return "".join(part[:1].upper() + part[1:] for part in re.split(r"[^A-Za-z0-9]+", value) if part)


def _assert_no_catalog_ref(obj) -> None:
    if isinstance(obj, dict):
        if CATALOG_REF_KEY in obj:
            raise ValueError(f"reserved key {CATALOG_REF_KEY} appeared in catalog payload")
        for v in obj.values():
            _assert_no_catalog_ref(v)
    elif isinstance(obj, list):
        for v in obj:
            _assert_no_catalog_ref(v)


def normalize_recipes_dag(recipes: list[dict]) -> tuple[list[dict], list[dict]]:
    _assert_no_catalog_ref(recipes)
    nodes: list[dict] = []
    node_idx: dict[str, int] = {}
    use_count: Counter[int] = Counter()

    def build_dag(obj):
        if isinstance(obj, list):
            return [build_dag(v) for v in obj]
        if isinstance(obj, dict):
            res = {k: build_dag(v) for k, v in obj.items()}
            key = json.dumps(res, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            nid = node_idx.get(key)
            if nid is None:
                nid = len(nodes)
                node_idx[key] = nid
                nodes.append(res)
            use_count[nid] += 1
            return ("__NODE__", nid)
        return obj

    dag_roots = [
        {
            **recipe,
            "arguments": build_dag(recipe["arguments"]),
            "sites": build_dag(recipe["sites"]),
            "basis": build_dag(recipe["basis"]),
            "expected_basis": build_dag(recipe["expected_basis"]),
            "composition": build_dag(recipe["composition"]),
        }
        for recipe in recipes
    ]

    shared_map: dict[int, int] = {}
    shared_table: list[dict] = []

    def emit_obj(obj):
        if isinstance(obj, tuple) and len(obj) == 2 and obj[0] == "__NODE__":
            nid = obj[1]
            if nid in shared_map:
                return {CATALOG_REF_KEY: shared_map[nid]}
            emitted = {k: emit_obj(v) for k, v in nodes[nid].items()}
            if use_count[nid] >= 2 and len(json.dumps(emitted, ensure_ascii=False, sort_keys=True, separators=(",", ":"))) >= 30:
                idx = len(shared_table)
                shared_map[nid] = idx
                shared_table.append(emitted)
                return {CATALOG_REF_KEY: idx}
            return emitted
        if isinstance(obj, list):
            return [emit_obj(v) for v in obj]
        if isinstance(obj, dict):
            return {k: emit_obj(v) for k, v in obj.items()}
        return obj

    normalized = [
        {
            **recipe,
            "arguments": emit_obj(recipe["arguments"]),
            "sites": emit_obj(recipe["sites"]),
            "basis": emit_obj(recipe["basis"]),
            "expected_basis": emit_obj(recipe["expected_basis"]),
            "composition": emit_obj(recipe["composition"]),
        }
        for recipe in dag_roots
    ]
    return shared_table, normalized


def build_catalog_bundle(catalog, compositions: Path) -> bytes:
    recipes = []
    for recipe in catalog["recipes"]:
        stem = recipe["module"]
        composition = json.loads((compositions / f"{stem}.composition.json").read_bytes())
        entry = {
            "id": recipe["id"],
            "goal": recipe["goal"],
            "module": stem,
            "arguments": recipe["arguments"],
            "sites": recipe["sites"],
            "return_type": recipe["return_type"],
            "return_source": recipe["return_source"],
            "input_ownership": recipe.get("input_ownership"),
            "basis": recipe["basis"],
            "expected_basis": recipe["expected_basis"],
            "composition": composition,
        }
        recipes.append(entry)
    shared_table, normalized_recipes = normalize_recipes_dag(recipes)
    bundle = {
        "schema": "atproto-goal-catalog@3",
        "identity": catalog["identity"],
        "goals": catalog["goals"],
        "shared": shared_table,
        "recipes": normalized_recipes,
        "selection_sha256": catalog["selection_sha256"],
        "solver_sha256": catalog["solver_sha256"],
    }
    raw = json.dumps(bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return gzip.compress(raw, compresslevel=9, mtime=0)


def emit_rust_goals(catalog, adapter, signature, sources, selection) -> str:
    mapping, kinds, _indices, names = native_sdk_bindings(adapter, signature, sources, selection)
    nodes_by_id = {node["id"]: node["shape"] for node in signature["nodes"]}

    def resolve_materialized(tid: str) -> str | None:
        seen = set()
        current = tid
        while current not in seen:
            seen.add(current)
            if current in mapping:
                return mapping[current]
            shape = nodes_by_id.get(current)
            if shape is not None and shape["tag"] == "Alias":
                current = shape["fields"]["target"]
            else:
                return None
        return None

    def input_variant_name(tid: str) -> str:
        resolved = resolve_materialized(tid)
        return variant(resolved if resolved is not None else ident(tid))

    recipes = catalog["recipes"]
    if len(recipes) != 66 or len(catalog["goals"]) != 64:
        raise ValueError("complete goal catalog required")
    q = json.dumps
    code = [
        "use crate::{adapter, client::{BinaryOutput, OperationSelection}, goals::*, lexicon::{self, WireValue}};",
        "use flate2::read::GzDecoder;",
        "use necoherence::{",
        "    exact_json::JsonValue,",
        "    network_effect::{AdapterObservation, AttemptIdentity, AttemptInput, EffectStatus, HeaderProvenance, HostConfiguration, HostObservation, HttpWireInstruction, NetworkState, RawHttpResponse, StartObservation, UnknownEffectReason},",
        "    request_progression::{ExecutionHandle, RequestIdentity},",
        "    semantic_codegen_runtime as rt,",
        "    semantic_composition::{GoalPortId, InputId, OutcomeId, PortId, SiteId},",
        "    semantic_exchange::{self as wire, GenerationFailure},",
        "    semantic_execution::{self as exec, CallResult, ExecutionFailure, ExecutionObservation, NetworkInstruction, PreparedCall, PreparedNetworkOwner, PreparedRun, Progress, Provider, ProviderImplementation},",
        "    semantic_types::SlotValue,",
        "    signature_admission::{self as admission, CheckedSignatureGeneration},",
        "    type_signatures::SignatureGenerationInput,",
        "};",
        "use std::{",
        "    collections::BTreeMap,",
        "    io::Read,",
        "    sync::{Arc, Mutex, OnceLock},",
        "};",
        "",
        "const GOALS_CATALOG_GZ: &[u8] = include_bytes!(\"goals_catalog.json.gz\");",
        "",
        "fn json_field<'a>(value: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {",
        "    match value {",
        "        JsonValue::Obj(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),",
        "        _ => None,",
        "    }",
        "}",
        "",
        "fn json_str(value: &JsonValue) -> Option<&str> {",
        "    match value {",
        "        JsonValue::Str(text) => Some(text.as_str()),",
        "        _ => None,",
        "    }",
        "}",
        "",
        "fn json_arr(value: &JsonValue) -> Option<&[JsonValue]> {",
        "    match value {",
        "        JsonValue::Arr(items) => Some(items.as_slice()),",
        "        _ => None,",
        "    }",
        "}",
        "",
        "fn resolve_value(value: &JsonValue, resolved: &[JsonValue], limit: usize) -> Result<JsonValue, GenerationFailure> {",
        "    match value {",
        "        JsonValue::Arr(items) => {",
        "            let mut out = Vec::with_capacity(items.len());",
        "            for item in items {",
        "                out.push(resolve_value(item, resolved, limit)?);",
        "            }",
        "            Ok(JsonValue::Arr(out))",
        "        }",
        "        JsonValue::Obj(map) => {",
        "            if map.len() == 1 {",
        "                if let Some((key, ref_val)) = map.first() {",
        "                    if key == \"$catalog_ref\" {",
        "                        let index = match ref_val {",
        "                            JsonValue::Int(int_val) => match int_val.to_string().parse::<usize>() {",
        "                                Ok(idx) => idx,",
        "                                Err(err) => {",
        "                                    let _ = err;",
        "                                    return Err(GenerationFailure::Syntax { path: \"$\".into(), message: \"invalid $catalog_ref index\".into() });",
        "                                }",
        "                            },",
        "                            _ => return Err(GenerationFailure::Syntax { path: \"$\".into(), message: \"invalid $catalog_ref index\".into() }),",
        "                        };",
        "                        if index >= limit {",
        "                            return Err(GenerationFailure::Syntax { path: \"$\".into(), message: format!(\"missing or cyclic $catalog_ref {index}\") });",
        "                        }",
        "                        return match resolved.get(index) {",
        "                            Some(item) => Ok(item.clone()),",
        "                            None => Err(GenerationFailure::Syntax { path: \"$\".into(), message: format!(\"missing or cyclic $catalog_ref {index}\") }),",
        "                        };",
        "                    }",
        "                }",
        "            }",
        "            let mut out = Vec::with_capacity(map.len());",
        "            for (k, v) in map {",
        "                if k == \"$catalog_ref\" {",
        "                    return Err(GenerationFailure::Syntax { path: \"$\".into(), message: \"malformed $catalog_ref object\".into() });",
        "                }",
        "                out.push((k.clone(), resolve_value(v, resolved, limit)?));",
        "            }",
        "            Ok(JsonValue::Obj(out))",
        "        }",
        "        other => Ok(other.clone()),",
        "    }",
        "}",
        "",
        "pub fn resolve_catalog_json(text: &str) -> Result<JsonValue, adapter::AdapterLoadFailure> {",
        "    let mut root: JsonValue = necoherence::exact_json::parse_json_text(text).map_err(|err| adapter::AdapterLoadFailure::Json { resource: \"goals_catalog.json.gz\", source: crate::json_failure::JsonFailure::from_syntax(err) })?;",
        "    let schema = json_field(&root, \"schema\").and_then(json_str).ok_or_else(|| adapter::AdapterLoadFailure::Generation(Arc::new(GenerationFailure::Syntax { path: \"$\".into(), message: \"missing goal catalog schema\".into() })))?;",
        "    if schema != \"atproto-goal-catalog@3\" {",
        "        return Err(adapter::AdapterLoadFailure::Generation(Arc::new(GenerationFailure::Syntax { path: \"$\".into(), message: format!(\"unsupported goal catalog schema: {schema}\") })));",
        "    }",
        "    let shared_raw = json_field(&root, \"shared\").and_then(json_arr).ok_or_else(|| adapter::AdapterLoadFailure::Generation(Arc::new(GenerationFailure::Syntax { path: \"$\".into(), message: \"missing shared table\".into() })))?;",
        "    let mut shared_resolved: Vec<JsonValue> = Vec::with_capacity(shared_raw.len());",
        "    for (idx, item) in shared_raw.iter().enumerate() {",
        "        let expanded = resolve_value(item, &shared_resolved, idx).map_err(|err| adapter::AdapterLoadFailure::Generation(Arc::new(err)))?;",
        "        shared_resolved.push(expanded);",
        "    }",
        "    let recipes_raw = json_field(&root, \"recipes\").and_then(json_arr).ok_or_else(|| adapter::AdapterLoadFailure::Generation(Arc::new(GenerationFailure::Syntax { path: \"$\".into(), message: \"missing recipes array\".into() })))?;",
        "    let mut recipes_resolved = Vec::with_capacity(recipes_raw.len());",
        "    for recipe in recipes_raw {",
        "        recipes_resolved.push(resolve_value(recipe, &shared_resolved, shared_resolved.len()).map_err(|err| adapter::AdapterLoadFailure::Generation(Arc::new(err)))?);",
        "    }",
        "    if let JsonValue::Obj(ref mut obj) = root {",
        "        obj.retain(|(k, _)| k != \"shared\" && k != \"recipes\");",
        "        obj.push((\"recipes\".into(), JsonValue::Arr(recipes_resolved)));",
        "    }",
        "    Ok(root)",
        "}",
        "",
        "fn catalog_json() -> Result<&'static JsonValue, adapter::AdapterLoadFailure> {",
        "    static CACHE: OnceLock<Result<JsonValue, adapter::AdapterLoadFailure>> = OnceLock::new();",
        "    let loaded = CACHE.get_or_init(|| {",
        "        let mut decoder = GzDecoder::new(GOALS_CATALOG_GZ);",
        "        let mut text = String::new();",
        "        decoder.read_to_string(&mut text).map_err(|source| adapter::AdapterLoadFailure::Gzip { resource: \"goals_catalog.json.gz\", source: Arc::new(source) })?;",
        "        resolve_catalog_json(&text)",
        "    });",
        "    loaded.as_ref().map_err(Clone::clone)",
        "}",
        "",
        "pub fn admit_recipe(recipe: RecipeId) -> Result<&'static CheckedSignatureGeneration, adapter::AdapterLoadFailure> {",
        "    static CACHE: OnceLock<Mutex<BTreeMap<RecipeId, &'static CheckedSignatureGeneration>>> = OnceLock::new();",
        "    let map = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));",
        "    {",
        "        let guard = match map.lock() {",
        "            Ok(guard) => guard,",
        "            Err(poisoned) => {",
        "                drop(poisoned);",
        "                return Err(adapter::AdapterLoadFailure::LockPoisoned(\"recipe admission\"));",
        "            }",
        "        };",
        "        if let Some(existing) = guard.get(&recipe).copied() {",
        "            return Ok(existing);",
        "        }",
        "    }",
        "    let base = adapter::initialize()?.into_generation();",
        "    let catalog = catalog_json()?;",
        "    let entry = json_field(catalog, \"recipes\").and_then(json_arr).and_then(|items| items.get(recipe.index())).ok_or_else(|| adapter::AdapterLoadFailure::MissingRecipe(recipe.as_str()))?;",
        "    let basis_text = rt::encode_json(json_field(entry, \"basis\").unwrap_or(&JsonValue::Null)).map_err(|err| adapter::AdapterLoadFailure::Generation(Arc::new(err)))?;",
        "    let expected_text = rt::encode_json(json_field(entry, \"expected_basis\").unwrap_or(&JsonValue::Null)).map_err(|err| adapter::AdapterLoadFailure::Generation(Arc::new(err)))?;",
        "    let basis = wire::decode_signature_basis(&basis_text).map_err(|err| adapter::AdapterLoadFailure::Generation(Arc::new(err)))?;",
        "    let expected = wire::decode_expected_signature_basis(&expected_text).map_err(|err| adapter::AdapterLoadFailure::Generation(Arc::new(err)))?;",
        "    let composition = match json_field(entry, \"composition\") {",
        "        Some(JsonValue::Null) | None => None,",
        "        Some(value) => Some(value.clone()),",
        "    };",
        "    let input = SignatureGenerationInput {",
        "        schema: base.input().schema.clone(),",
        "        basis,",
        "        signatures: base.input().signatures.clone(),",
        "        composition,",
        "        entrypoints: Vec::new(),",
        "    };",
        "    let admitted = admission::admit_signature_generation(&expected, input).map_err(|err| adapter::AdapterLoadFailure::Admission(Arc::new(err)))?;",
        "    let leaked: &'static CheckedSignatureGeneration = Box::leak(Box::new(admitted));",
        "    let mut guard = match map.lock() {",
        "        Ok(guard) => guard,",
        "        Err(poisoned) => {",
        "            drop(poisoned);",
        "            return Err(adapter::AdapterLoadFailure::LockPoisoned(\"recipe admission\"));",
        "        }",
        "    };",
        "    Ok(*guard.entry(recipe).or_insert(leaked))",
        "}",
    ]
    for enum, values in (("GoalId", catalog["goals"]), ("RecipeId", [recipe["id"] for recipe in recipes])):
        code.append(
            "#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)] pub enum "
            + enum
            + "{"
            + ",".join(variant(value) for value in values)
            + "}"
        )
        code.append(
            "impl "
            + enum
            + "{pub fn as_str(self)->&'static str{match self{"
            + ",".join("Self::" + variant(value) + "=>" + q(value) for value in values)
            + "}}pub fn parse(value:&str)->Option<Self>{match value{"
            + ",".join(q(value) + "=>Some(Self::" + variant(value) + ")" for value in values)
            + ",_=>None}}}"
        )
    code.append(
        "impl GoalId{pub const ALL:&'static [GoalId]=&["
        + ",".join("Self::" + variant(goal) for goal in catalog["goals"])
        + "];pub fn recipes(self)->&'static [RecipeId]{match self{"
        + ",".join(
            "Self::"
            + variant(goal)
            + "=>&["
            + ",".join(
                "RecipeId::" + variant(recipe["id"])
                for recipe in recipes
                if recipe["goal"] == goal
            )
            + "]"
            for goal in catalog["goals"]
        )
        + "}}}"
    )
    code.append(
        "impl RecipeId{pub const ALL:&'static [RecipeId]=&["
        + ",".join("Self::" + variant(recipe["id"]) for recipe in recipes)
        + "];pub fn index(self)->usize{match self{"
        + ",".join(
            f"Self::{variant(recipe['id'])}=>{idx}" for idx, recipe in enumerate(recipes)
        )
        + "}}pub fn goal(self)->GoalId{match self{"
        + ",".join(
            "Self::" + variant(recipe["id"]) + "=>GoalId::" + variant(recipe["goal"])
            for recipe in recipes
        )
        + "}}pub(crate) fn descriptor(self)->RecipeDescriptor{match self{"
    )
    input_types = sorted({argument["type_id"] for recipe in recipes for argument in recipe["arguments"]})
    for recipe in recipes:
        ports = []
        for argument in recipe["arguments"]:
            ownership = (
                "SelectedSession"
                if argument["kind"] == "SelectedSessionDid"
                else (
                    "VideoAcquisition"
                    if (argument.get("ownership") or {}).get("BlueskyVideoUpload") == "ProviderDerived"
                    else "Caller"
                )
            )
            ports.append(
                "PortRequirement{id:"
                + q(argument["id"])
                + ",type_id:"
                + q(argument["type_id"])
                + ",ownership:PortOwnership::"
                + ownership
                + "}"
            )
        effects = [site["effect"] for site in recipe["sites"]]
        binary_sites = [
            site["id"]
            for site in recipe["sites"]
            if any(port["kind"] == "RawBody" for port in site["inputs"])
        ]
        code.append(
            "Self::"
            + variant(recipe["id"])
            + "=>RecipeDescriptor{ports:&["
            + ",".join(ports)
            + "],sites:&["
            + ",".join(
                "RecipeSite{id:" + q(site["id"]) + ",operation:" + q(site["operation"]) + "}"
                for site in recipe["sites"]
            )
            + "],installs_session:"
            + str("install-session" in effects).lower()
            + ",acquires_service:"
            + str("acquire-service" in effects).lower()
            + ",refresh:"
            + str("refresh-session" in effects).lower()
            + ",video:"
            + str(recipe["id"] == "video.upload.status").lower()
            + ",binary_sites:&["
            + ",".join(map(q, binary_sites))
            + "]},"
        )
    code.append("}}}")

    def input_rust_type(tid: str) -> str:
        resolved = resolve_materialized(tid)
        return "lexicon::" + resolved if resolved is not None else "rt::JsonValue"

    code.append(
        "#[derive(Clone)]pub enum GoalInput{"
        + ",".join(input_variant_name(tid) + "(" + input_rust_type(tid) + ")" for tid in input_types)
        + "}"
    )
    code.append(
        "impl GoalInput{pub fn type_id(&self)->&'static str{match self{"
        + ",".join("Self::" + input_variant_name(tid) + "(_)=>" + q(tid) for tid in input_types)
        + "}}"
    )
    code.append(
        "pub(crate) fn admit(self,cx:&lexicon::Context<'_>,generation:&CheckedSignatureGeneration)->Result<Self,adapter::AdapterRuntimeFailure>{let reference=generation.graph().nodes.iter().find(|node|node.reference.definition_name.as_ref()==self.type_id()).map(|node|&node.reference).ok_or_else(||adapter::AdapterRuntimeFailure::Runtime(rt::RuntimeFailure::UnknownTargetType{target_id:self.type_id().to_owned()}))?;match self{"
    )
    for tid in input_types:
        v = input_variant_name(tid)
        resolved = resolve_materialized(tid)
        if resolved is not None:
            code.append(
                "Self::"
                + v
                + "(value)=>{let wire=rt::encode_json(&value.write_wire(cx).map_err(adapter::AdapterRuntimeFailure::Runtime)?).map_err(adapter::AdapterRuntimeFailure::Number)?;Ok(Self::"
                + v
                + "(lexicon::decode_with_defaults::<lexicon::"
                + resolved
                + ">(cx,&wire).map_err(adapter::AdapterRuntimeFailure::Runtime)?.into_value()))},"
            )
        else:
            code.append(
                "Self::"
                + v
                + "(value)=>{let wire=rt::encode_json(&value).map_err(adapter::AdapterRuntimeFailure::Number)?;let validator=necoherence::semantic_validation::PreparedValidator::new(generation.graph(),necoherence::semantic_validation::FormatWorkspace::empty());let defaulted=necoherence::semantic_validation::decode_with_defaults(&validator,reference,&wire).map_err(|err|adapter::AdapterRuntimeFailure::Runtime(rt::RuntimeFailure::Defaults(err)))?;Ok(Self::"
                + v
                + "(defaulted.value().clone()))},"
            )
    code.append("}}")
    code.append(
        "pub(crate) fn write_wire_value(&self,cx:&lexicon::Context<'_>)->Result<JsonValue,adapter::AdapterRuntimeFailure>{match self{"
        + ",".join(
            "Self::"
            + input_variant_name(tid)
            + ("(value)=>value.write_wire(cx).map_err(adapter::AdapterRuntimeFailure::Runtime)" if resolve_materialized(tid) is not None else "(value)=>Ok(value.clone())")
            for tid in input_types
        )
        + "}}}"
    )
    raw_types = [tid for tid in input_types if kinds[tid] == "RawBody"]
    from_json_arms = []
    for tid in input_types:
        if tid in raw_types:
            continue
        v = input_variant_name(tid)
        resolved = resolve_materialized(tid)
        if resolved is not None:
            from_json_arms.append(
                q(tid)
                + "=>Some(lexicon::decode_with_defaults::<lexicon::"
                + resolved
                + ">(cx,text).map(|value|Self::"
                + v
                + "(value.into_value())).map_err(adapter::AdapterRuntimeFailure::Runtime)),"
            )
        else:
            from_json_arms.append(
                q(tid)
                + "=>Some(necoherence::exact_json::parse_json_text(text).map_err(|err|adapter::AdapterRuntimeFailure::Json(adapter::ParseJsonFailure(err))).and_then(|value|{let cx=lexicon::initialize(generation).map_err(adapter::AdapterRuntimeFailure::Basis)?;cx.validate_value("
                + q(tid)
                + ",&value).map_err(adapter::AdapterRuntimeFailure::Runtime)?;Ok(Self::"
                + v
                + "(value))})),"
            )
    code.append(
        "impl GoalInput{pub(crate) fn from_json(type_id:&str,cx:&lexicon::Context<'_>,generation:&CheckedSignatureGeneration,_reference:&necoherence::semantic_types::TypeRef,text:&str)->Option<Result<Self,adapter::AdapterRuntimeFailure>>{match type_id{"
        + "".join(from_json_arms)
        + "_=>None}}"
    )
    code.append(
        "pub(crate) fn from_bytes(type_id:&str,bytes:Vec<u8>)->Option<Self>{match type_id{"
        + "".join(
            q(tid)
            + "=>Some(Self::"
            + input_variant_name(tid)
            + "(lexicon::"
            + resolve_materialized(tid)
            + "(rt::Bytes{data:bytes,wire:None}))),"
            for tid in raw_types
        )
        + "_=>None}}}"
    )
    code.append(
        "pub enum SessionValue{Acquired(lexicon::com_atproto_server_createSession__defs_main_output_schema),Refreshed(lexicon::com_atproto_server_refreshSession__defs_main_output_schema)}"
    )
    goal_recipes = {goal: next(recipe for recipe in recipes if recipe["goal"] == goal) for goal in catalog["goals"]}

    def goal_type(goal):
        if goal == "session.current":
            return "SessionValue"
        tid = goal_recipes[goal]["return_type"]
        if kinds[tid] == "Unit":
            return "()"
        if kinds[tid] == "RawBody":
            return "BinaryOutput"
        resolved = resolve_materialized(tid)
        return "lexicon::" + resolved if resolved is not None else "rt::JsonValue"

    code.append(
        "pub enum GoalValue{"
        + ",".join(variant(goal) + "(" + goal_type(goal) + ")" for goal in catalog["goals"])
        + "}"
    )

    def goal_view(goal):
        pattern = "Self::" + variant(goal)
        if goal == "session.current":
            return pattern + "(value)=>Ok(value.view())"
        tid = goal_recipes[goal]["return_type"]
        kind = kinds[tid]
        if kind == "Unit":
            return pattern + "(())=>Ok(GoalValueView::Json(\"null\".into()))"
        if kind == "RawBody":
            return pattern + "(value)=>Ok(GoalValueView::Binary(value))"
        if resolve_materialized(tid) is None:
            return pattern + "(value)=>json_view(value.clone())"
        return pattern + "(value)=>json_view(value.write_wire(cx).map_err(adapter::AdapterRuntimeFailure::Runtime)?)"

    code.append(
        "impl GoalValue{pub(crate) fn view(&self,cx:&lexicon::Context<'_>)->Result<GoalValueView<'_>,adapter::AdapterRuntimeFailure>{match self{"
        + ",".join(goal_view(goal) for goal in catalog["goals"])
        + "}}}"
    )
    code.extend([
        "pub struct GoalExecutionFailure {",
        "    pub recipe: RecipeId,",
        "    pub cause: ExecutionFailure,",
        "    pub provider: Option<GoalProviderFailure>,",
        "}",
        "impl GoalExecutionFailure {",
        "    pub fn provider(&self) -> Option<&GoalProviderFailure> {",
        "        self.provider.as_ref()",
        "    }",
        "}",
        "pub struct GoalDeclaredFailure {",
        "    pub recipe: RecipeId,",
        "    pub embedding: String,",
        "    pub value: SlotValue,",
        "}",
        "",
        "fn slot_to_json(slot: SlotValue, label: &str) -> Result<JsonValue, ExecutionFailure> {",
        "    match slot {",
        "        SlotValue::Present(value) => Ok(value),",
        "        SlotValue::Null => Ok(JsonValue::Null),",
        "        SlotValue::Absent => Err(ExecutionFailure::InvalidPlan(format!(\"missing port {label}\"))),",
        "    }",
        "}",
        "",
        "fn build_attempt(recipe: RecipeId, site_id: &str, ordinal: u64) -> AttemptInput {",
        "    AttemptInput {",
        "        attempt: AttemptIdentity {",
        "            logical: RequestIdentity {",
        "                kind: \"atproto-goal\".into(),",
        "                provenance: format!(\"{}:{site_id}\", recipe.as_str()),",
        "                revision: 1u64.into(),",
        "            },",
        "            ordinal: ordinal.into(),",
        "        },",
        "        instruction: HttpWireInstruction {",
        "            method: \"POST\".into(),",
        "            target: format!(\"https://goal.local/{site_id}\"),",
        "            headers: Vec::new(),",
        "            body: Vec::new(),",
        "        },",
        "        deadline: None,",
        "        configuration: HostConfiguration {",
        "            request_body_limit: 1024u64.into(),",
        "            response_body_limit: 1024u64.into(),",
        "            cancellation: None,",
        "            monotonic_clock: None,",
        "        },",
        "    }",
        "}",
        "",
        "fn dispatch_site(",
        "    recipe: RecipeId,",
        "    site: &'static str,",
        "    operation: &str,",
        "    effect: &str,",
        "    params_json: JsonValue,",
        "    input_json: JsonValue,",
        "    run: &mut GoalRun<'_, '_>,",
        ") -> Result<JsonValue, GoalProviderFailure> {",
        "    match operation {",
    ])
    emitted_ops = set()
    for recipe in recipes:
        for site in recipe["sites"]:
            op_id = site["operation"]
            if op_id in emitted_ops:
                continue
            emitted_ops.add(op_id)
            params = next(p for p in site["inputs"] if p["id"] == "params")
            body = next(p for p in site["inputs"] if p["id"] == "input")
            out_tid = site["output"]
            provider_site = op_id == "app.bsky.video.uploadVideo"
            code.append(f"        {q(op_id)} => {{")
            args = []
            if params["kind"] != "Unit":
                code.append(
                    f"            let params_val: lexicon::{mapping[params['type_id']]} = native(run.cx, run.generation, {q(params['type_id'])}, params_json)?;"
                )
                args.append("params_val")
            if body["kind"] == "RawBody":
                code.append(
                    f"            let input_val: lexicon::{mapping[body['type_id']]} = native(run.cx, run.generation, {q(body['type_id'])}, input_json)?;"
                )
                if not provider_site:
                    code.append("            let media_type = run.media_type(recipe, site)?;")
                    args.extend(["&media_type", "&input_val.0.data"])
            elif body["kind"] != "Unit":
                code.append(
                    f"            let input_val: lexicon::{mapping[body['type_id']]} = native(run.cx, run.generation, {q(body['type_id'])}, input_json)?;"
                )
                args.append("input_val")
            if op_id == "com.atproto.server.getServiceAuth":
                code.append(
                    "            let service = if effect == \"acquire-service\" { Some(run.service_binding(&params_val)?) } else { None };"
                )
            if provider_site:
                code.append(
                    "            let provider = matches!(run.effects.video, Some(VideoContract::BlueskyVideoUpload { .. }));"
                )
                code.append(
                    "            let output = if provider {"
                    " let name = match &run.effects.video { Some(VideoContract::BlueskyVideoUpload { name }) => name.clone(), _ => return Err(GoalProviderFailure::Binding(GoalBindingFailure::MissingVideoContract)) };"
                    " let did = run.effects.session.as_ref().ok_or(GoalProviderFailure::Binding(GoalBindingFailure::MissingSession))?.binding().did().clone();"
                    " let response = run.invoke(recipe, site, |client, execution| crate::sdk::upload_video_bluesky_provider(client, execution, did, name, &input_val.0.data))?;"
                    " let output = run.receipt(recipe, site, OperationSelection::BlueskyVideoUpload, response, None);"
                    f" lexicon::{mapping[out_tid]} {{ jobStatus: output, extras: Vec::new() }}"
                    " } else {"
                    " let media_type = run.media_type(recipe, site)?;"
                    f" let response = run.invoke(recipe, site, |client, execution| crate::sdk::{names[op_id]}(client, execution, {(', '.join(args) + ', ') if args else ''}&media_type, &input_val.0.data))?;"
                    f" run.receipt(recipe, site, OperationSelection::Lexicon({q(op_id)}), response, None)"
                    " };"
                )
            else:
                suffix = ", " + ", ".join(args) if args else ""
                code.append(
                    f"            let response = run.invoke(recipe, site, |client, execution| crate::sdk::{names[op_id]}(client, execution{suffix}))?;"
                )
                selection_expr = f"OperationSelection::Lexicon({q(op_id)})"
                if kinds[out_tid] == "RawBody":
                    code.append(
                        f"            let media_type = Some(response.output.media_type.clone()); let output = run.receipt(recipe, site, {selection_expr}, response, media_type); let output = lexicon::{mapping[out_tid]}(rt::Bytes {{ data: output.bytes, wire: None }});"
                    )
                elif kinds[out_tid] == "Unit":
                    code.append(
                        f"            run.receipt(recipe, site, {selection_expr}, response, None); let output = lexicon::{mapping[out_tid]};"
                    )
                else:
                    code.append(
                        f"            let output = run.receipt(recipe, site, {selection_expr}, response, None);"
                    )
            if op_id in ("com.atproto.server.createSession", "com.atproto.server.refreshSession"):
                code.append(
                    "            if effect == \"install-session\" || effect == \"refresh-session\" { run.install(recipe, site, &output.did, &output.accessJwt, &output.refreshJwt, effect == \"refresh-session\")?; }"
                )
            elif op_id == "com.atproto.server.deleteSession":
                code.append(
                    "            if effect == \"clear-session\" { run.clear_session(recipe, site)?; }"
                )
            elif op_id == "com.atproto.server.getServiceAuth":
                code.append(
                    "            if let Some(service) = service { run.acquire_service(site, service, &output.token)?; }"
                )
            code.append(
                "            output.write_wire(run.cx).map_err(|cause| GoalProviderFailure::Binding(GoalBindingFailure::Native(cause)))"
            )
            code.append("        }")
    code.extend([
        "        _ => Err(GoalProviderFailure::Binding(GoalBindingFailure::MissingSite(site))),",
        "    }",
        "}",
        "",
        "fn site_effect(recipe: RecipeId, site: &str) -> &'static str {",
        "    match (recipe, site) {",
    ])
    for recipe in recipes:
        for site in recipe["sites"]:
            if site["effect"] != "none":
                code.append(
                    f"        (RecipeId::{variant(recipe['id'])}, {q(site['id'])}) => {q(site['effect'])},"
                )
    code.extend([
        "        _ => \"none\",",
        "    }",
        "}",
        "",
        "fn decode_goal_value(recipe: RecipeId, raw: JsonValue, run: &GoalRun<'_, '_>) -> Result<GoalValue, GoalFailureCause> {",
        "    match recipe {",
    ])
    for recipe in recipes:
        rid = "RecipeId::" + variant(recipe["id"])
        gv = "GoalValue::" + variant(recipe["goal"])
        rtid = recipe["return_type"]
        rkind = kinds[rtid]
        if recipe["goal"] == "session.current":
            if "refresh" in recipe["id"]:
                expr = f"SessionValue::Refreshed(native(run.cx, run.generation, {q(rtid)}, raw).map_err(GoalFailureCause::Provider)?)"
            else:
                expr = f"SessionValue::Acquired(native(run.cx, run.generation, {q(rtid)}, raw).map_err(GoalFailureCause::Provider)?)"
            code.append(f"        {rid} => Ok({gv}({expr})),")
        elif rkind == "Unit":
            code.append(f"        {rid} => Ok({gv}(())),")
        elif rkind == "RawBody":
            code.append(
                f"        {rid} => {{ let raw_val: lexicon::{mapping[rtid]} = native(run.cx, run.generation, {q(rtid)}, raw).map_err(GoalFailureCause::Provider)?; Ok({gv}(BinaryOutput {{ bytes: raw_val.0.data, media_type: run.source_media_type(recipe, {q(recipe['return_source']['site'])})? }})) }}"
            )
        elif resolve_materialized(rtid) is not None:
            code.append(
                f"        {rid} => Ok({gv}(native(run.cx, run.generation, {q(rtid)}, raw).map_err(GoalFailureCause::Provider)?)),"
            )
        else:
            code.append(f"        {rid} => Ok({gv}(raw)),")
    code.extend([
        "    }",
        "}",
        "",
        "pub(crate) fn execute(recipe: RecipeId, inputs: &GoalInputs, run: &mut GoalRun<'_, '_>) -> Result<GoalValue, GoalFailureCause> {",
        "    let admitted_gen = admit_recipe(recipe).map_err(GoalFailureCause::Preparation)?;",
        "    let prepared_admission = admitted_gen.prepare_admission().map_err(|err| GoalFailureCause::Preparation(adapter::AdapterLoadFailure::Admission(Arc::new(adapter::CompositionAdmissionFailure(format!(\"{err:?}\"))))))?.ok_or(GoalFailureCause::Preparation(adapter::AdapterLoadFailure::MissingComposition))?;",
        "    let prepared_run = PreparedRun::new(prepared_admission.admitted());",
        "    let descriptor = recipe.descriptor();",
        "    let mut initial_values: Vec<(InputId, SlotValue)> = Vec::new();",
        "    for port in descriptor.ports {",
        "        let value = match port.ownership {",
        "            PortOwnership::SelectedSession => {",
        "                let did = run.effects.session.as_ref().ok_or(GoalFailureCause::Provider(GoalProviderFailure::Binding(GoalBindingFailure::MissingSession)))?.binding().did().as_str().to_owned();",
        "                JsonValue::Str(did)",
        "            }",
        "            PortOwnership::VideoAcquisition => {",
        "                if let Some((audience, lxm, expires_at, _, _)) = &run.video_binding {",
        "                    let adapter_cx = crate::initialize_lexicon().map_err(|cause| GoalFailureCause::Provider(GoalProviderFailure::Sdk(crate::SdkFailure::new(\"com.atproto.server.getServiceAuth\", crate::ExecutionPhase::Initialization, crate::SdkFailureKind::Initialization, crate::SdkCause::LexiconInitialization(cause)))))?;",
        "                    let exp = rt::Integer::from(*expires_at);",
        "                    let validated_exp = crate::execution_policy::service_expiry(adapter_cx, &exp).map_err(|cause| GoalFailureCause::Provider(match cause {",
        "                        crate::execution_policy::ExpiryFailure::Policy(policy) => GoalProviderFailure::Policy(policy),",
        "                        crate::execution_policy::ExpiryFailure::Runtime(runtime) => GoalProviderFailure::Sdk(crate::SdkFailure::new(\"com.atproto.server.getServiceAuth\", crate::ExecutionPhase::Codec, crate::SdkFailureKind::Runtime, crate::SdkCause::Runtime(runtime))),",
        "                    }))?;",
        "                    JsonValue::Obj(vec![",
        "                        (\"aud\".into(), JsonValue::Str(audience.as_str().into())),",
        "                        (\"lxm\".into(), JsonValue::Str(lxm.as_str().into())),",
        "                        (\"exp\".into(), JsonValue::Int(validated_exp.into())),",
        "                    ])",
        "                } else {",
        "                    let input = inputs.get(recipe, port.id).ok_or_else(|| GoalFailureCause::Selection(GoalSelectionFailure::UnknownPort { recipe, port: port.id.into() }))?;",
        "                    input.write_wire_value(run.cx).map_err(|cause| GoalFailureCause::Input { recipe, port: port.id.into(), cause })?",
        "                }",
        "            }",
        "            PortOwnership::Caller => {",
        "                let input = inputs.get(recipe, port.id).ok_or_else(|| GoalFailureCause::Selection(GoalSelectionFailure::UnknownPort { recipe, port: port.id.into() }))?;",
        "                input.write_wire_value(run.cx).map_err(|cause| GoalFailureCause::Input { recipe, port: port.id.into(), cause })?",
        "            }",
        "        };",
        "        initial_values.push((InputId(port.id.to_owned()), SlotValue::Present(value)));",
        "    }",
        "    let pending_args: Arc<Mutex<BTreeMap<String, (JsonValue, JsonValue)>>> = Arc::new(Mutex::new(BTreeMap::new()));",
        "    let pending_outputs: Arc<Mutex<BTreeMap<String, JsonValue>>> = Arc::new(Mutex::new(BTreeMap::new()));",
        "    let mut providers: Vec<Provider> = Vec::new();",
        "    for site in descriptor.sites {",
        "        let signature = prepared_run.input().signatures.iter().find(|sig| sig.reference.identity == site.operation).ok_or(GoalFailureCause::Preparation(adapter::AdapterLoadFailure::MissingSignature(site.operation)))?;",
        "        let site_id = site.id.to_owned();",
        "        let args_slot = Arc::clone(&pending_args);",
        "        let out_slot = Arc::clone(&pending_outputs);",
        "        let prepare_site = site_id.clone();",
        "        let decode_site = site_id;",
        "        providers.push(Provider {",
        "            reference: signature.reference.clone(),",
        "            implementation: ProviderImplementation::PreparedHttp(PreparedNetworkOwner {",
        "                prepare: Arc::new(move |arguments| {",
        "                    let params = slot_to_json(arguments.owned(&PortId(\"params\".into()))?, \"params\")?;",
        "                    let body = slot_to_json(arguments.owned(&PortId(\"input\".into()))?, \"input\")?;",
        "                    let mut guard = match args_slot.lock() {",
        "                        Ok(guard) => guard,",
        "                        Err(poisoned) => {",
        "                            drop(poisoned);",
        "                            return Err(ExecutionFailure::InvalidPlan(\"goal argument lock poisoned\".into()));",
        "                        }",
        "                    };",
        "                    guard.insert(prepare_site.clone(), (params, body));",
        "                    Ok(PreparedCall::Ready(Arc::new(build_attempt(recipe, &prepare_site, 0))))",
        "                }),",
        "                decode: Arc::new(move |_response| {",
        "                    let mut guard = match out_slot.lock() {",
        "                        Ok(guard) => guard,",
        "                        Err(poisoned) => {",
        "                            drop(poisoned);",
        "                            return Err(ExecutionFailure::InvalidPlan(\"goal output lock poisoned\".into()));",
        "                        }",
        "                    };",
        "                    let output = guard.remove(&decode_site).ok_or_else(|| ExecutionFailure::InvalidPlan(format!(\"missing output for {decode_site}\")))?;",
        "                    Ok(CallResult {",
        "                        outcome: OutcomeId(\"success\".into()),",
        "                        outputs: vec![(PortId(\"output\".into()), SlotValue::Present(output))],",
        "                    })",
        "                }),",
        "            }),",
        "        });",
        "    }",
        "    let workspace = prepared_run.workspace();",
        "    let mut progress = exec::start(&prepared_run, workspace, providers, initial_values, NetworkState::default()).map_err(|failure| GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: failure.cause, provider: None }))?;",
        "    let mut delivery_step: u64 = 0;",
        "    loop {",
        "        match progress {",
        "            Progress::Completed(exec::ExecutionResult::Success(outputs), _) => {",
        "                let raw = match outputs.into_iter().find(|(id, _)| *id == &GoalPortId(\"output\".into())) {",
        "                    Some((_, slot)) => slot,",
        "                    None => SlotValue::Null,",
        "                };",
        "                let json = match raw { SlotValue::Present(value) => value, SlotValue::Null => JsonValue::Null, SlotValue::Absent => return Err(GoalFailureCause::Output(adapter::AdapterRuntimeFailure::Contract(\"goal output absent\".to_owned()))) };",
        "                return decode_goal_value(recipe, json, run);",
        "            }",
        "            Progress::Completed(exec::ExecutionResult::Failure(embedding, value), _) => {",
        "                return Err(GoalFailureCause::Declared(GoalDeclaredFailure { recipe, embedding: embedding.0.clone(), value }));",
        "            }",
        "            Progress::Pending(execution, NetworkInstruction::Send) => {",
        "                let send = execution.send_command().ok_or_else(|| GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::InvalidPlan(\"missing send command\".into()), provider: None }))?;",
        "                let attempt = send.prepared.input.attempt.clone();",
        "                let target_url = &send.prepared.input.instruction.target;",
        "                let target_site = match target_url.strip_prefix(\"https://goal.local/\") {",
        "                    Some(rest) => rest,",
        "                    None => target_url.as_str(),",
        "                }.to_owned();",
        "                let site_meta = descriptor.sites.iter().find(|s| s.id == target_site).ok_or_else(|| GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::InvalidPlan(format!(\"unknown site {target_site}\")), provider: None }))?;",
        "                let (params_json, input_json) = match pending_args.lock() {",
        "                    Ok(mut guard) => guard.remove(&target_site).ok_or_else(|| GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::InvalidPlan(format!(\"missing prepared arguments for {target_site}\")), provider: None }))?,",
        "                    Err(poisoned) => {",
        "                        drop(poisoned);",
        "                        return Err(GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::InvalidPlan(\"goal argument lock poisoned\".into()), provider: None }));",
        "                    }",
        "                };",
        "                let output_json = match dispatch_site(recipe, site_meta.id, site_meta.operation, site_effect(recipe, site_meta.id), params_json, input_json, run) {",
        "                    Ok(value) => value,",
        "                    Err(provider_err) => {",
        "                        let message = provider_err.to_string();",
        "                        return Err(GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::Provider(SiteId(target_site), message), provider: Some(provider_err) }));",
        "                    }",
        "                };",
        "                match pending_outputs.lock() {",
        "                    Ok(mut guard) => { guard.insert(target_site, output_json); }",
        "                    Err(poisoned) => {",
        "                        drop(poisoned);",
        "                        return Err(GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::InvalidPlan(\"goal output lock poisoned\".into()), provider: None }));",
        "                    }",
        "                }",
        "                let handle = ExecutionHandle { value: Arc::<str>::from(format!(\"goal-{delivery_step}\")) };",
        "                progress = exec::resume(execution, ExecutionObservation::Start(StartObservation::Started { attempt, handle })).map_err(|failure| GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: failure.cause, provider: None }))?;",
        "            }",
        "            Progress::Pending(execution, NetworkInstruction::Observe) => {",
        "                let started = execution.observed_attempt().ok_or_else(|| GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::InvalidPlan(\"missing started attempt\".into()), provider: None }))?;",
        "                let attempt = started.prepared.input.attempt.clone();",
        "                let handle = started.handle.clone();",
        "                delivery_step += 1;",
        "                progress = exec::resume(",
        "                    execution,",
        "                    ExecutionObservation::Host(HostObservation::Delivered {",
        "                        delivery: 0u64.into(),",
        "                        observation: AdapterObservation::ResponseObservation {",
        "                            attempt,",
        "                            handle,",
        "                            source_sequence: None,",
        "                            response: RawHttpResponse { status: 200u64.into(), headers: Vec::new(), body: Vec::new() },",
        "                            provenance: HeaderProvenance::LibraryNormalized,",
        "                            effect: EffectStatus::Unknown { reason: UnknownEffectReason::NoResponse },",
        "                        },",
        "                    }),",
        "                ).map_err(|failure| GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: failure.cause, provider: None }))?;",
        "            }",
        "        }",
        "    }",
        "}",
    ])
    return "\n".join(code) + "\n"


def emit_goals(catalog, compositions: Path, adapter, signature, sources, selection):
    catalog_gz = build_catalog_bundle(catalog, compositions)
    rust_source = emit_rust_goals(catalog, adapter, signature, sources, selection)
    return [
        ("rust", "goals", "packages/rust/src/goals_generated.rs", rust_source),
        ("rust", "goals", "packages/rust/src/goals_catalog.json.gz", catalog_gz),
        ("python", "goals", "packages/python/src/neco_atproto/goals_catalog.json.gz", catalog_gz),
        ("typescript", "goals", "packages/typescript/src/goals_catalog.json.gz", catalog_gz),
        ("java", "goals", "packages/java/src/main/resources/neco/atproto/goals_catalog.json.gz", catalog_gz),
        ("gleam", "goals", "packages/gleam/priv/goals_catalog.json.gz", catalog_gz),
    ]
