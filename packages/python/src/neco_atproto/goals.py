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


GoalResult = GoalSuccess | GoalDeclaredFailure | GoalExecutionFailure
SiteDispatcher = Callable[[SiteCall], SiteOutcome]

_CATALOG_CACHE: dict[str, Any] | None = None
_ADMITTED_CACHE: dict[str, ts.CheckedSignatureGeneration] = {}


def _catalog() -> dict[str, Any]:
    global _CATALOG_CACHE
    if _CATALOG_CACHE is None:
        raw = resources.files("neco_atproto").joinpath("goals_catalog.json.gz").read_bytes()
        _CATALOG_CACHE = json.loads(gzip.decompress(raw).decode("utf-8"))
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
        "signatures": catalog["signatures"],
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


def execute_recipe(
    recipe_id: str,
    inputs: Mapping[str, Any],
    dispatch: SiteDispatcher,
) -> GoalResult:
    admitted = admit_recipe(recipe_id)
    composition = admitted.admitted_composition
    if composition is None:
        return GoalExecutionFailure(recipe_id, "", "recipe composition absent")
    descriptor = recipe_descriptor(recipe_id)
    goal_id = descriptor["goal"]
    initial_values = tuple(
        (sc.InputId(arg["id"]), PresentValue(inputs[arg["id"]]))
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
            site = sites_by_id[site_id]
            params_val, body_val = pending_args.pop(site_id)
            try:
                outcome = dispatch(
                    SiteCall(
                        recipe_id=recipe_id,
                        site_id=site_id,
                        operation=site["operation"],
                        effect=site["effect"],
                        params=params_val,
                        body=body_val,
                    )
                )
            except Exception as err:
                return GoalExecutionFailure(recipe_id, goal_id, err)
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
]
