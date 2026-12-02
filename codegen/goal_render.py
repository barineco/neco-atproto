import gzip
import json
import re
from pathlib import Path

from sdk_render import native_sdk_bindings


def ident(value):
    return re.sub(r"[^A-Za-z0-9_]", "_", value)


def variant(value):
    return "".join(part[:1].upper() + part[1:] for part in re.split(r"[^A-Za-z0-9]+", value) if part)


def build_catalog_bundle(catalog, compositions: Path, signature) -> bytes:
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
    bundle = {
        "schema": "atproto-goal-catalog@2",
        "identity": catalog["identity"],
        "goals": catalog["goals"],
        "recipes": recipes,
        "signatures": signature,
        "selection_sha256": catalog["selection_sha256"],
        "solver_sha256": catalog["solver_sha256"],
    }
    raw = json.dumps(bundle, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return gzip.compress(raw, compresslevel=9, mtime=0)


def emit_rust_goals(catalog, adapter, signature, sources, rust_indices, ts_exports, selection) -> str:
    mapping, kinds, _indices, names = native_sdk_bindings(adapter, signature, sources, rust_indices, ts_exports, selection)
    recipes = catalog["recipes"]
    if len(recipes) != 66 or len(catalog["goals"]) != 64:
        raise ValueError("complete goal catalog required")
    q = json.dumps
    code = [
        "use crate::{client::{BinaryOutput, OperationSelection}, goals::*, lexicon::{self, WireValue}};",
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
        "fn catalog_json() -> Result<&'static serde_json::Value, GenerationFailure> {",
        "    static CACHE: OnceLock<Result<serde_json::Value, String>> = OnceLock::new();",
        "    let loaded = CACHE.get_or_init(|| {",
        "        let mut decoder = GzDecoder::new(GOALS_CATALOG_GZ);",
        "        let mut text = String::new();",
        "        decoder.read_to_string(&mut text).map_err(|err| err.to_string())?;",
        "        serde_json::from_str(&text).map_err(|err| err.to_string())",
        "    });",
        "    match loaded {",
        "        Ok(value) => Ok(value),",
        "        Err(message) => Err(GenerationFailure::Encoding(message.clone())),",
        "    }",
        "}",
        "",
        "pub fn admit_recipe(recipe: RecipeId) -> Result<&'static CheckedSignatureGeneration, GenerationFailure> {",
        "    static CACHE: OnceLock<Mutex<BTreeMap<RecipeId, &'static CheckedSignatureGeneration>>> = OnceLock::new();",
        "    let map = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));",
        "    if let Some(existing) = map.lock().map_err(|_| GenerationFailure::Encoding(\"recipe admission lock poisoned\".into()))?.get(&recipe).copied() {",
        "        return Ok(existing);",
        "    }",
        "    let base = lexicon::initialize()?;",
        "    let catalog = catalog_json()?;",
        "    let entry = catalog[\"recipes\"].get(recipe.index()).ok_or_else(|| GenerationFailure::Encoding(format!(\"missing recipe {}\", recipe.as_str())))?;",
        "    let basis_text = serde_json::to_string(&entry[\"basis\"]).map_err(|err| GenerationFailure::Encoding(err.to_string()))?;",
        "    let expected_text = serde_json::to_string(&entry[\"expected_basis\"]).map_err(|err| GenerationFailure::Encoding(err.to_string()))?;",
        "    let basis = wire::decode_signature_basis(&basis_text)?;",
        "    let expected = wire::decode_expected_signature_basis(&expected_text)?;",
        "    let input = SignatureGenerationInput {",
        "        schema: base.input().schema.clone(),",
        "        basis,",
        "        signatures: base.input().signatures.clone(),",
        "        composition: Some(entry[\"composition\"].clone()),",
        "        entrypoints: Vec::new(),",
        "    };",
        "    let admitted = admission::admit_signature_generation(&expected, input).map_err(|err| GenerationFailure::Admission(Box::new(err)))?;",
        "    let leaked: &'static CheckedSignatureGeneration = Box::leak(Box::new(admitted));",
        "    let mut guard = map.lock().map_err(|_| GenerationFailure::Encoding(\"recipe admission lock poisoned\".into()))?;",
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
    code.append(
        "#[derive(Clone)]pub enum GoalInput{"
        + ",".join(variant(mapping[tid]) + "(lexicon::" + mapping[tid] + ")" for tid in input_types)
        + "}"
    )
    code.append(
        "impl GoalInput{pub fn type_id(&self)->&'static str{match self{"
        + ",".join("Self::" + variant(mapping[tid]) + "(_)=>" + q(tid) for tid in input_types)
        + "}}"
    )
    code.append(
        "pub(crate) fn admit(self,cx:&lexicon::Context<'_>,generation:&CheckedSignatureGeneration)->Result<Self,rt::RuntimeFailure>{let reference=generation.graph().nodes.iter().find(|node|node.reference.definition_name.as_ref()==self.type_id()).map(|node|&node.reference).ok_or_else(||rt::representation(\"goal input type\"))?;match self{"
    )
    for tid in input_types:
        v = variant(mapping[tid])
        code.append(
            "Self::"
            + v
            + "(value)=>{let wire=rt::encode_json(&value.write_wire(cx)?)?;Ok(Self::"
            + v
            + "(lexicon::decode_with_defaults::<lexicon::"
            + mapping[tid]
            + ">(cx,reference,&wire)?.into_value()))},"
        )
    code.append("}}")
    code.append(
        "pub(crate) fn write_wire_value(&self,cx:&lexicon::Context<'_>)->Result<JsonValue,rt::RuntimeFailure>{match self{"
        + ",".join(
            "Self::" + variant(mapping[tid]) + "(value)=>value.write_wire(cx)"
            for tid in input_types
        )
        + "}}}"
    )
    raw_types = [tid for tid in input_types if kinds[tid] == "RawBody"]
    code.append(
        "impl GoalInput{pub(crate) fn from_json(type_id:&str,cx:&lexicon::Context<'_>,reference:&necoherence::semantic_types::TypeRef,text:&str)->Option<Result<Self,rt::RuntimeFailure>>{match type_id{"
        + "".join(
            q(tid)
            + "=>Some(lexicon::decode_with_defaults::<lexicon::"
            + mapping[tid]
            + ">(cx,reference,text).map(|value|Self::"
            + variant(mapping[tid])
            + "(value.into_value()))),"
            for tid in input_types
            if tid not in raw_types
        )
        + "_=>None}}"
    )
    code.append(
        "pub(crate) fn from_bytes(type_id:&str,bytes:Vec<u8>)->Option<Self>{match type_id{"
        + "".join(
            q(tid)
            + "=>Some(Self::"
            + variant(mapping[tid])
            + "(lexicon::"
            + mapping[tid]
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
        return "()" if kinds[tid] == "Unit" else ("BinaryOutput" if kinds[tid] == "RawBody" else "lexicon::" + mapping[tid])

    code.append(
        "pub enum GoalValue{"
        + ",".join(variant(goal) + "(" + goal_type(goal) + ")" for goal in catalog["goals"])
        + "}"
    )

    def goal_view(goal):
        pattern = "Self::" + variant(goal)
        if goal == "session.current":
            return pattern + "(value)=>Ok(value.view())"
        kind = kinds[goal_recipes[goal]["return_type"]]
        if kind == "Unit":
            return pattern + "(())=>Ok(GoalValueView::Json(\"null\".into()))"
        if kind == "RawBody":
            return pattern + "(value)=>Ok(GoalValueView::Binary(value))"
        return pattern + "(value)=>json_view(value.write_wire(cx)?)"

    code.append(
        "impl GoalValue{pub(crate) fn view(&self,cx:&lexicon::Context<'_>)->Result<GoalValueView<'_>,rt::RuntimeFailure>{match self{"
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
    # Emit one dispatch arm per unique SDK operation used across all 66 recipes!
    seen_ops = {}
    for recipe in recipes:
        for site in recipe["sites"]:
            seen_ops.setdefault(site["operation"], site)
    for op_id, site in sorted(seen_ops.items()):
        params = next(port for port in site["inputs"] if port["id"] == "params")
        body = next(port for port in site["inputs"] if port["id"] == "input")
        out_tid = site["output"]
        code.append(f"        {q(op_id)} => {{")
        args = []
        if params["kind"] != "Unit":
            code.append(
                f"            let params_val: lexicon::{mapping[params['type_id']]} = native(run.cx, run.generation, {q(params['type_id'])}, params_json)?;"
            )
            args.append("params_val")
        provider_site = op_id == "app.bsky.video.uploadVideo"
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
                " let job_status = output.write_wire(run.cx).map_err(|cause| GoalProviderFailure::Binding(GoalBindingFailure::Native(cause)))?;"
                f" lexicon::{mapping[out_tid]} {{ jobStatus: Some(job_status), extras: Vec::new() }}"
                " } else {"
                " let media_type = run.media_type(recipe, site)?;"
                f" let response = run.invoke(recipe, site, |client, execution| crate::sdk::{names[op_id]}(client, execution, {', '.join(args)}))?;"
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
                "            if effect == \"clear-session\" { *run.effects.session = None; run.completed_effects.push(GoalEffect::SessionCleared { site }); }"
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
        else:
            code.append(
                f"        {rid} => Ok({gv}(native(run.cx, run.generation, {q(rtid)}, raw).map_err(GoalFailureCause::Provider)?)),"
            )
    code.extend([
        "    }",
        "}",
        "",
        "pub(crate) fn execute(recipe: RecipeId, inputs: &GoalInputs, run: &mut GoalRun<'_, '_>) -> Result<GoalValue, GoalFailureCause> {",
        "    let admitted_gen = admit_recipe(recipe).map_err(GoalFailureCause::Preparation)?;",
        "    let prepared_admission = admitted_gen.prepare_admission().map_err(|err| GoalFailureCause::Preparation(GenerationFailure::Encoding(format!(\"{err:?}\"))))?.ok_or_else(|| GoalFailureCause::Preparation(GenerationFailure::Encoding(\"recipe composition absent\".into())))?;",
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
        "                    JsonValue::Obj(vec![",
        "                        (\"aud\".into(), JsonValue::Str(audience.as_str().into())),",
        "                        (\"lxm\".into(), JsonValue::Str(lxm.as_str().into())),",
        "                        (\"exp\".into(), JsonValue::Num((*expires_at).into())),",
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
        "        let signature = prepared_run.input().signatures.iter().find(|sig| sig.reference.identity == site.operation).ok_or_else(|| GoalFailureCause::Preparation(GenerationFailure::Encoding(format!(\"missing signature for {}\", site.operation))))?;",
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
        "                    args_slot.lock().map_err(|_| ExecutionFailure::InvalidPlan(\"goal argument lock poisoned\".into()))?.insert(prepare_site.clone(), (params, body));",
        "                    Ok(PreparedCall::Ready(Arc::new(build_attempt(recipe, &prepare_site, 0))))",
        "                }),",
        "                decode: Arc::new(move |_response| {",
        "                    let output = out_slot.lock().map_err(|_| ExecutionFailure::InvalidPlan(\"goal output lock poisoned\".into()))?.remove(&decode_site).ok_or_else(|| ExecutionFailure::InvalidPlan(format!(\"missing output for {decode_site}\")))?;",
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
        "                let raw = outputs.into_iter().find(|(id, _)| *id == &GoalPortId(\"output\".into())).map(|(_, slot)| slot).unwrap_or(SlotValue::Null);",
        "                let json = match raw { SlotValue::Present(value) => value, SlotValue::Null => JsonValue::Null, SlotValue::Absent => return Err(GoalFailureCause::Output(rt::representation(\"goal output absent\"))) };",
        "                return decode_goal_value(recipe, json, run);",
        "            }",
        "            Progress::Completed(exec::ExecutionResult::Failure(embedding, value), _) => {",
        "                return Err(GoalFailureCause::Declared(GoalDeclaredFailure { recipe, embedding: embedding.0.clone(), value }));",
        "            }",
        "            Progress::Pending(execution, NetworkInstruction::Send) => {",
        "                let send = execution.send_command().ok_or_else(|| GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::InvalidPlan(\"missing send command\".into()), provider: None }))?;",
        "                let attempt = send.prepared.input.attempt.clone();",
        "                let target_url = &send.prepared.input.instruction.target;",
        "                let target_site = target_url.strip_prefix(\"https://goal.local/\").unwrap_or(target_url).to_owned();",
        "                let site_meta = descriptor.sites.iter().find(|s| s.id == target_site).ok_or_else(|| GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::InvalidPlan(format!(\"unknown site {target_site}\")), provider: None }))?;",
        "                let (params_json, input_json) = pending_args.lock().map_err(|_| GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::InvalidPlan(\"goal argument lock poisoned\".into()), provider: None }))?.remove(&target_site).ok_or_else(|| GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::InvalidPlan(format!(\"missing prepared arguments for {target_site}\")), provider: None }))?;",
        "                let output_json = match dispatch_site(recipe, site_meta.id, site_meta.operation, site_effect(recipe, site_meta.id), params_json, input_json, run) {",
        "                    Ok(value) => value,",
        "                    Err(provider_err) => {",
        "                        let message = provider_err.to_string();",
        "                        return Err(GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::Provider(SiteId(target_site), message), provider: Some(provider_err) }));",
        "                    }",
        "                };",
        "                pending_outputs.lock().map_err(|_| GoalFailureCause::Execution(GoalExecutionFailure { recipe, cause: ExecutionFailure::InvalidPlan(\"goal output lock poisoned\".into()), provider: None }))?.insert(target_site, output_json);",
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


def emit_goals(catalog, compositions: Path, adapter, signature, sources, rust_indices, ts_exports, selection):
    catalog_gz = build_catalog_bundle(catalog, compositions, signature)
    rust_source = emit_rust_goals(catalog, adapter, signature, sources, rust_indices, ts_exports, selection)
    return [
        ("rust", "goals", "packages/rust/src/goals_generated.rs", rust_source),
        ("rust", "goals", "packages/rust/src/goals_catalog.json.gz", catalog_gz),
        ("python", "goals", "packages/python/src/neco_atproto/goals_catalog.json.gz", catalog_gz),
        ("typescript", "goals", "packages/typescript/src/goals_catalog.json.gz", catalog_gz),
        ("java", "goals", "packages/java/src/main/resources/neco/atproto/goals_catalog.json.gz", catalog_gz),
        ("gleam", "goals", "packages/gleam/priv/goals_catalog.json.gz", catalog_gz),
    ]
