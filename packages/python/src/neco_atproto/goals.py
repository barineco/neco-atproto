from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import gzip
from importlib import resources
import json
from typing import Any

from necoherence import network_effect as ne
from necoherence import semantic_composition as sc
from necoherence import semantic_execution as se
from necoherence import type_signatures as ts
from necoherence.request_progression import ExecutionHandle, RequestIdentity
from necoherence.signature_values import ABSENT_VALUE, NULL_VALUE, PresentValue

from . import adapter

CATALOG_REF_KEY = "$catalog_ref"


class CatalogResolutionError(ValueError):
    pass


def _resolve_node(value: Any, resolved: list[Any], limit: int) -> Any:
    if isinstance(value, list):
        return [_resolve_node(item, resolved, limit) for item in value]
    if isinstance(value, dict):
        if CATALOG_REF_KEY in value:
            if len(value) != 1:
                raise CatalogResolutionError("malformed $catalog_ref object")
            idx = value[CATALOG_REF_KEY]
            if type(idx) is not int or idx < 0 or idx >= limit:
                raise CatalogResolutionError(f"missing or cyclic $catalog_ref: {idx!r}")
            return resolved[idx]
        return {k: _resolve_node(v, resolved, limit) for k, v in value.items()}
    return value


def resolve_catalog(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise CatalogResolutionError("goal catalog root must be an object")
    schema = raw.get("schema")
    if schema != "atproto-goal-catalog@3":
        raise CatalogResolutionError(f"unsupported goal catalog schema: {schema!r}")
    shared_raw = raw.get("shared")
    if not isinstance(shared_raw, list):
        raise CatalogResolutionError("goal catalog missing shared table")
    recipes_raw = raw.get("recipes")
    if not isinstance(recipes_raw, list):
        raise CatalogResolutionError("goal catalog missing recipes array")
    resolved_shared: list[Any] = []
    for idx, item in enumerate(shared_raw):
        resolved_shared.append(_resolve_node(item, resolved_shared, idx))
    resolved_recipes = [_resolve_node(recipe, resolved_shared, len(resolved_shared)) for recipe in recipes_raw]
    out = dict(raw)
    out.pop("shared", None)
    out["recipes"] = resolved_recipes
    return out


@dataclass(frozen=True, slots=True)
class SiteCall:
    recipe_id: str
    site_id: str
    operation: str
    effect: str
    params: Any
    body: Any


@dataclass(frozen=True, slots=True)
class SiteOutcome:
    outcome_id: str
    port_id: str
    value: Any

    @staticmethod
    def success(value: Any) -> SiteOutcome:
        return SiteOutcome("success", "output", value)

    @staticmethod
    def error(error_name: str, body: Any) -> SiteOutcome:
        return SiteOutcome(f"error:{error_name}", "error", body)


@dataclass(frozen=True, slots=True)
class GoalSuccess:
    recipe_id: str
    goal_id: str
    value: Any


@dataclass(frozen=True, slots=True)
class GoalDeclaredFailure:
    recipe_id: str
    goal_id: str
    embedding: str
    value: Any


@dataclass(frozen=True, slots=True)
class GoalExecutionFailure:
    recipe_id: str
    goal_id: str
    cause: object
    detail: object = None


GoalResult = GoalSuccess | GoalDeclaredFailure | GoalExecutionFailure
SiteDispatcher = Callable[[SiteCall], SiteOutcome]

_CATALOG_CACHE: dict[str, Any] | None = None
_ADMITTED_CACHE: dict[str, ts.CheckedSignatureGeneration] = {}


def _catalog() -> dict[str, Any]:
    global _CATALOG_CACHE
    if _CATALOG_CACHE is None:
        raw = resources.files("neco_atproto").joinpath("goals_catalog.json.gz").read_bytes()
        _CATALOG_CACHE = resolve_catalog(json.loads(gzip.decompress(raw).decode("utf-8")))
    return _CATALOG_CACHE


def goal_ids() -> tuple[str, ...]:
    return tuple(_catalog()["goals"])


def recipe_ids() -> tuple[str, ...]:
    return tuple(entry["id"] for entry in _catalog()["recipes"])


def recipes_for_goal(goal_id: str) -> tuple[str, ...]:
    return tuple(entry["id"] for entry in _catalog()["recipes"] if entry["goal"] == goal_id)


def recipe_descriptor(recipe_id: str) -> dict[str, Any]:
    for entry in _catalog()["recipes"]:
        if entry["id"] == recipe_id:
            return {
                "id": entry["id"],
                "goal": entry["goal"],
                "arguments": entry["arguments"],
                "sites": entry["sites"],
                "return_type": entry["return_type"],
                "return_source": entry["return_source"],
                "input_ownership": entry.get("input_ownership"),
            }
    raise KeyError(f"unknown recipe: {recipe_id}")


def admit_recipe(recipe_id: str) -> ts.CheckedSignatureGeneration:
    cached = _ADMITTED_CACHE.get(recipe_id)
    if cached is not None:
        return cached
    catalog = _catalog()
    entry = next((item for item in catalog["recipes"] if item["id"] == recipe_id), None)
    if entry is None:
        raise KeyError(f"unknown recipe: {recipe_id}")
    expected = ts.decode_expected_signature_basis(json.dumps(entry["expected_basis"], separators=(",", ":")))
    exchange = {
        "schema": "ncoh-checked-generation@5",
        "basis": entry["basis"],
        "signatures": adapter.SIGNATURE_LIBRARY,
        "composition": entry["composition"],
        "entrypoints": [],
    }
    admitted = ts.admit_signature_generation(expected, json.dumps(exchange, separators=(",", ":")))
    _ADMITTED_CACHE[recipe_id] = admitted
    return admitted


def _slot_value(value: Any) -> sc.SlotValue:
    if value is None:
        return NULL_VALUE
    return PresentValue(value)


def _unpack_slot(slot: sc.SlotValue) -> Any:
    if slot is ABSENT_VALUE or slot is NULL_VALUE:
        return None
    if isinstance(slot, PresentValue):
        return slot.value
    return None


def _sanitize_site_value(value: Any) -> Any:
    if isinstance(value, list):
        return [_sanitize_site_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_sanitize_site_value(item) for item in value)
    if not isinstance(value, Mapping):
        return value
    out: dict[str, Any] = {}
    for key, val in value.items():
        if key in ("accessJwt", "refreshJwt"):
            out[key] = "<redacted>"
        else:
            out[key] = _sanitize_site_value(val)
    return out


def _record_completed_site(
    completed: list[GoalResult],
    call: SiteCall,
    outcome: SiteOutcome,
) -> None:
    sanitized = _sanitize_site_value(outcome.value)
    if outcome.outcome_id == "success":
        completed.append(GoalSuccess(call.recipe_id, call.site_id, sanitized))
    else:
        completed.append(GoalDeclaredFailure(call.recipe_id, call.site_id, outcome.outcome_id, sanitized))


def _enrich_superseded_failure(
    recipe_id: str,
    goal_id: str,
    completed: list[GoalResult],
    call: SiteCall,
    err: Exception,
) -> GoalExecutionFailure:
    if getattr(err, "kind", None) == "session_superseded":
        existing = getattr(err, "detail", None)
        base = dict(existing) if isinstance(existing, Mapping) else {}
        operation = base.get("operation")
        if not isinstance(operation, str):
            operation = call.operation
        detail: dict[str, Any] = {
            **base,
            "operation": operation,
            "completed_results": list(completed),
        }
        cause: Exception = err
        try:
            cause = type(err)("session_superseded", str(err), detail)
        except TypeError:
            pass
        return GoalExecutionFailure(recipe_id, goal_id, cause, detail=detail)
    return GoalExecutionFailure(recipe_id, goal_id, err)


def execute_recipe(
    recipe_id: str,
    inputs: Mapping[str, Any],
    dispatch: SiteDispatcher,
) -> GoalResult:
    try:
        admitted = admit_recipe(recipe_id)
    except KeyError:
        return GoalExecutionFailure(recipe_id, "", f"unknown recipe {recipe_id}")
    composition = admitted.admitted_composition
    if composition is None:
        return GoalExecutionFailure(recipe_id, "", "recipe composition absent")
    descriptor = recipe_descriptor(recipe_id)
    goal_id = descriptor["goal"]
    initial_values = tuple(
        (sc.InputId(arg["id"]), NULL_VALUE if inputs[arg["id"]] is None else PresentValue(inputs[arg["id"]]))
        for arg in descriptor["arguments"]
        if arg["id"] in inputs
    )
    sites_by_op = {site["operation"]: site for site in descriptor["sites"]}
    sites_by_id = {site["id"]: site for site in descriptor["sites"]}
    pending_args: dict[str, tuple[Any, Any]] = {}
    pending_outcomes: dict[str, SiteOutcome] = {}
    providers: list[se.Provider] = []
    for sig in composition.prepared.input.signatures:
        site = sites_by_op.get(sig.reference.identity)
        if site is None:
            continue
        site_id = site["id"]

        def _make_provider(sid: str, ref: sc.FunctionRef) -> se.Provider:
            def _prepare(arguments: tuple[tuple[sc.PortId, sc.SlotValue], ...]) -> se.ReadyCall:
                arg_map = {port.value: _unpack_slot(slot) for port, slot in arguments}
                pending_args[sid] = (arg_map.get("params"), arg_map.get("input"))
                attempt = ne.AttemptIdentity(
                    RequestIdentity("atproto-goal", f"{recipe_id}:{sid}", 1),
                    0,
                )
                return se.ReadyCall(
                    ne.AttemptInput(
                        attempt,
                        ne.HttpWireInstruction("POST", f"https://goal.local/{sid}", (), b""),
                        None,
                        ne.HostConfiguration(1024, 1024),
                    )
                )

            def _decode(_response: ne.RawHttpResponse) -> se.CallResult | se.ExecutionFailure:
                outcome = pending_outcomes.pop(sid, None)
                if outcome is None:
                    return se.InvalidPlan(f"missing site outcome for {sid}")
                return se.CallResult(
                    sc.OutcomeId(outcome.outcome_id),
                    ((sc.PortId(outcome.port_id), _slot_value(outcome.value)),),
                )

            return se.Provider(ref, se.PreparedHttpProvider(se.PreparedNetworkOwner(_prepare, _decode)))

        providers.append(_make_provider(site_id, sig.reference))

    progress: se.Progress | se.RunFailure = se.start(
        composition,
        tuple(providers),
        initial_values,
        ne.empty_network_state(),
    )
    step = 0
    completed_results: list[GoalResult] = []
    while True:
        if isinstance(progress, se.RunFailure):
            return GoalExecutionFailure(recipe_id, goal_id, progress.cause)
        if isinstance(progress, se.Completed):
            result = progress.result
            if isinstance(result, se.Success):
                raw = next(
                    (slot for port_id, slot in result.outputs if port_id == sc.GoalPortId("output")),
                    NULL_VALUE,
                )
                return GoalSuccess(recipe_id, goal_id, _unpack_slot(raw))
            if isinstance(result, se.DeclaredFailure):
                return GoalDeclaredFailure(
                    recipe_id,
                    goal_id,
                    result.embedding.value,
                    _unpack_slot(result.value),
                )
            return GoalExecutionFailure(recipe_id, goal_id, result)
        instruction = progress.instruction
        if isinstance(instruction, se.Send):
            target = instruction.command.prepared.input.instruction.target
            site_id = target.removeprefix("https://goal.local/")
            site = sites_by_id.get(site_id)
            args = pending_args.pop(site_id, None)
            if site is None or args is None:
                return GoalExecutionFailure(recipe_id, goal_id, f"unknown site {site_id}")
            params_val, body_val = args
            site_call = SiteCall(
                recipe_id=recipe_id,
                site_id=site_id,
                operation=site["operation"],
                effect=site["effect"],
                params=params_val,
                body=body_val,
            )
            try:
                outcome = dispatch(site_call)
            except Exception as err:
                return _enrich_superseded_failure(recipe_id, goal_id, completed_results, site_call, err)
            _record_completed_site(completed_results, site_call, outcome)
            pending_outcomes[site_id] = outcome
            handle = ExecutionHandle(f"goal-{step}")
            step += 1
            progress = se.resume(
                progress.execution,
                se.StartObservation(ne.Started(instruction.command.prepared.input.attempt, handle)),
            )
            continue
        if isinstance(instruction, se.Observe):
            started = instruction.started
            progress = se.resume(
                progress.execution,
                se.HostObservation(
                    ne.DeliveredObservation(
                        0,
                        ne.ResponseObservation(
                            started.prepared.input.attempt,
                            started.handle,
                            None,
                            ne.RawHttpResponse(200, (), b""),
                            ne.HeaderProvenance.LIBRARY_NORMALIZED,
                            ne.Unknown(ne.UnknownEffectReason.NO_RESPONSE),
                        ),
                    )
                ),
            )
            continue
        return GoalExecutionFailure(recipe_id, goal_id, instruction)


__all__ = [
    "CatalogResolutionError",
    "GoalDeclaredFailure",
    "GoalExecutionFailure",
    "GoalResult",
    "GoalSuccess",
    "SiteCall",
    "SiteDispatcher",
    "SiteOutcome",
    "admit_recipe",
    "execute_recipe",
    "goal_ids",
    "recipe_descriptor",
    "recipe_ids",
    "recipes_for_goal",
    "resolve_catalog",
]
