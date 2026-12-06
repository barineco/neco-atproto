import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import necoherence/composition_plan as plan
import necoherence/exact_json as json
import necoherence/network_effect as network
import necoherence/semantic_generation_runtime as runtime
import necoherence/semantic_generation_values as values
import necoherence/semantic_signatures as signatures
import necoherence/semantic_types as types

pub type SiteDescriptor {
  SiteDescriptor(id: String, operation: String, effect: String)
}

pub type RecipeDescriptor {
  RecipeDescriptor(
    id: String,
    goal: String,
    argument_ids: List(String),
    sites: List(SiteDescriptor),
  )
}

pub type SiteCall {
  SiteCall(
    recipe_id: String,
    site_id: String,
    operation: String,
    effect: String,
    params: Option(json.JsonValue),
    body: Option(json.JsonValue),
  )
}

pub type SiteOutcome {
  SiteOutcome(outcome_id: String, outputs: List(#(String, json.JsonValue)))
}

pub fn site_success(value: Option(json.JsonValue)) -> SiteOutcome {
  case value {
    None -> SiteOutcome("success", [])
    Some(v) -> SiteOutcome("success", [#("output", v)])
  }
}

pub fn site_error(error_name: String, body: json.JsonValue) -> SiteOutcome {
  SiteOutcome("error:" <> error_name, [#("error", body)])
}

pub type GoalResult {
  GoalSuccess(
    value: Option(json.JsonValue),
    outputs: List(#(String, json.JsonValue)),
  )
  GoalDeclaredFailure(embedding: String, value: Option(json.JsonValue))
  GoalExecutionFailure(stage: String, message: String)
}

type RawRecipe =
  #(
    String,
    String,
    List(String),
    List(#(String, String, String)),
    String,
    String,
  )

@external(erlang, "goals_ffi", "load_catalog")
fn ffi_load_catalog() -> Result(#(List(String), List(RawRecipe)), String)

@external(erlang, "goals_ffi", "resolve_catalog_json")
pub fn resolve_catalog_json(text: String) -> Result(Nil, String)

@external(erlang, "goals_ffi", "cache_get")
fn ffi_cache_get(key: String) -> Result(signatures.CheckedGeneration, Nil)

@external(erlang, "goals_ffi", "cache_put")
fn ffi_cache_put(key: String, value: signatures.CheckedGeneration) -> Nil

fn catalog() -> #(List(String), List(RawRecipe)) {
  case ffi_load_catalog() {
    Ok(data) -> data
    Error(reason) -> panic as { "failed to load goal catalog: " <> reason }
  }
}

fn to_descriptor(raw: RawRecipe) -> RecipeDescriptor {
  let #(id, goal, args, raw_sites, _, _) = raw
  let sites =
    list.map(raw_sites, fn(s) { SiteDescriptor(s.0, s.1, s.2) })
  RecipeDescriptor(id, goal, args, sites)
}

pub fn goal_ids() -> List(String) {
  let #(goals, _) = catalog()
  goals
}

pub fn recipe_ids() -> List(String) {
  let #(_, recipes) = catalog()
  list.map(recipes, fn(r) { r.0 })
}

pub fn recipes_for_goal(goal_id: String) -> List(String) {
  let #(_, recipes) = catalog()
  recipes
  |> list.filter(fn(r) { r.1 == goal_id })
  |> list.map(fn(r) { r.0 })
}

pub fn recipe_descriptor(recipe_id: String) -> Result(RecipeDescriptor, Nil) {
  use #(_, recipes) <- result.try(
    ffi_load_catalog() |> result.replace_error(Nil),
  )
  recipes
  |> list.find(fn(r) { r.0 == recipe_id })
  |> result.map(to_descriptor)
}

fn find_raw_recipe(recipe_id: String) -> Result(RawRecipe, String) {
  use #(_, recipes) <- result.try(
    ffi_load_catalog()
    |> result.map_error(fn(reason) { "failed to load goal catalog: " <> reason }),
  )
  list.find(recipes, fn(r) { r.0 == recipe_id })
  |> result.replace_error("unknown recipe: " <> recipe_id)
}

pub fn admit_recipe(
  recipe_id: String,
) -> Result(signatures.CheckedGeneration, String) {
  case ffi_cache_get(recipe_id) {
    Ok(checked) -> Ok(checked)
    Error(_) ->
      case find_raw_recipe(recipe_id) {
        Error(reason) -> Error(reason)
        Ok(#(_, _, _, _, expected_json, exchange_json)) ->
          case signatures.admit_generation(expected_json, exchange_json) {
            Ok(checked) -> {
              ffi_cache_put(recipe_id, checked)
              Ok(checked)
            }
            Error(failure) -> Error(string.inspect(failure))
          }
      }
  }
}

pub fn execute_recipe(
  recipe_id: String,
  inputs: List(#(String, json.JsonValue)),
  dispatch: fn(SiteCall) -> SiteOutcome,
) -> GoalResult {
  case find_raw_recipe(recipe_id) {
    Error(reason) -> GoalExecutionFailure("lookup", reason)
    Ok(raw) -> {
      let descriptor = to_descriptor(raw)
      case admit_recipe(recipe_id) {
        Error(reason) -> GoalExecutionFailure("admission", reason)
        Ok(checked) ->
          case signatures.checked_composition(checked) {
            None ->
              GoalExecutionFailure("admission", "recipe had no composition")
            Some(comp) -> run_admitted(recipe_id, descriptor, checked, comp, inputs, dispatch)
          }
      }
    }
  }
}

fn run_admitted(
  recipe_id: String,
  descriptor: RecipeDescriptor,
  checked: signatures.CheckedGeneration,
  comp: plan.CheckedComposition,
  inputs: List(#(String, json.JsonValue)),
  dispatch: fn(SiteCall) -> SiteOutcome,
) -> GoalResult {
  let comp_input = plan.prepared_input(plan.checked_prepared(comp))
  let arguments =
    comp_input.initial_inputs
    |> list.filter_map(fn(initial) {
      case initial.source {
        plan.Argument -> {
          let slot = case list.key_find(inputs, initial.id.value) {
            Error(_) -> types.Absent
            Ok(json.JsonValueNull) -> types.Null
            Ok(val) -> types.Present(val)
          }
          Ok(#(initial.id, slot))
        }
        plan.SuppliedValue(_) -> Error(Nil)
      }
    })

  let config = network.HostConfiguration(16_777_216, 16_777_216, None, None)

  let providers =
    list.map(comp_input.signatures, fn(sig) {
      let op_id = sig.reference.identity
      let site = case
        list.find(descriptor.sites, fn(s) { s.operation == op_id })
      {
        Ok(s) -> s
        Error(_) -> SiteDescriptor(op_id, op_id, "HttpRequestResponse")
      }
      case sig.effect {
        plan.PureFunction | plan.DataOnly ->
          runtime.Provider(
            sig.reference,
            runtime.Pure(fn(port_values) {
              let call_inputs = ports_to_pairs(port_values)
              let outcome =
                dispatch(SiteCall(
                  recipe_id,
                  site.id,
                  op_id,
                  site.effect,
                  option.from_result(list.key_find(call_inputs, "params")),
                  option.from_result(list.key_find(call_inputs, "input")),
                ))
              to_outcome_values(sig, outcome)
            }),
          )
        plan.HttpRequestResponse ->
          runtime.Provider(
            sig.reference,
            runtime.PreparedHttp(runtime.PreparedNetworkOwner(
              prepare: fn(port_values) {
                let call_inputs = ports_to_pairs(port_values)
                let payload =
                  json.JsonValueObj([
                    #("site", json.JsonValueStr(site.id)),
                    #("operation", json.JsonValueStr(op_id)),
                    #("effect", json.JsonValueStr(site.effect)),
                    #("inputs", json.JsonValueObj(call_inputs)),
                  ])
                case values.encode_wire(payload) {
                  Error(_) ->
                    Error(runtime.ProviderFailure(
                      plan.SiteId(site.id),
                      "failed to encode dispatch payload",
                    ))
                  Ok(encoded) -> {
                    let attempt =
                      network.AttemptIdentity(
                        network.request_identity(
                          op_id,
                          recipe_id <> ":" <> site.id,
                          1,
                        ),
                        0,
                      )
                    let wire =
                      network.HttpWireInstruction(
                        "POST",
                        "https://goal.local/" <> site.id,
                        [],
                        bit_array.from_string(encoded),
                      )
                    Ok(runtime.Ready(network.AttemptInput(
                      attempt,
                      wire,
                      None,
                      config,
                    )))
                  }
                }
              },
              decode: fn(response) {
                case bit_array.to_string(response.body) {
                  Error(_) ->
                    Error(runtime.ProviderFailure(
                      plan.SiteId(site.id),
                      "non-utf8 response body",
                    ))
                  Ok(text) ->
                    case values.parse_wire(text) {
                      Error(_) ->
                        Error(runtime.ProviderFailure(
                          plan.SiteId(site.id),
                          "invalid response json",
                        ))
                      Ok(json.JsonValueObj(members)) ->
                        case
                          list.key_find(members, "outcome"),
                          list.key_find(members, "outputs")
                        {
                          Ok(json.JsonValueStr(outcome_id)),
                            Ok(json.JsonValueObj(out_members))
                          ->
                            to_outcome_values(
                              sig,
                              SiteOutcome(outcome_id, out_members),
                            )
                          _, _ ->
                            Error(runtime.ProviderFailure(
                              plan.SiteId(site.id),
                              "malformed response envelope",
                            ))
                        }
                      Ok(_) ->
                        Error(runtime.ProviderFailure(
                          plan.SiteId(site.id),
                          "response must be object",
                        ))
                    }
                }
              },
            )),
          )
      }
    })

  case
    signatures.start_generation(
      checked,
      arguments,
      providers,
      network.empty_state(),
    )
  {
    None -> GoalExecutionFailure("execution", "composition absent")
    Some(step) -> drive_loop(recipe_id, step, dispatch, 1)
  }
}

fn drive_loop(
  recipe_id: String,
  step: Result(runtime.Progress, runtime.RunFailure),
  dispatch: fn(SiteCall) -> SiteOutcome,
  handle_seq: Int,
) -> GoalResult {
  case step {
    Error(failure) ->
      GoalExecutionFailure("execution", string.inspect(failure.cause))
    Ok(runtime.Completed(result_val, _)) ->
      case result_val {
        runtime.Success(goal_outputs) -> {
          let pairs =
            list.map(goal_outputs, fn(item) {
              #(item.0.value, slot_to_json(item.1))
            })
          let primary = case list.key_find(pairs, "output") {
            Ok(v) -> Some(v)
            Error(_) ->
              case pairs {
                [#(_, v), ..] -> Some(v)
                [] -> None
              }
          }
          GoalSuccess(primary, pairs)
        }
        runtime.Failure(embedding, slot) ->
          GoalDeclaredFailure(embedding.value, slot_to_option(slot))
      }
    Ok(runtime.Pending(execution, instruction)) ->
      case instruction {
        runtime.Send(command) -> {
          let attempt = command.prepared.input.attempt
          let handle =
            network.ExecutionHandle("goal-exec-" <> int.to_string(handle_seq))
          let next =
            runtime.resume(
              execution,
              runtime.Start(network.StartedObservation(attempt, handle)),
            )
          drive_loop(recipe_id, next, dispatch, handle_seq + 1)
        }
        runtime.Observe(started) -> {
          let attempt = started.prepared.input.attempt
          case bit_array.to_string(started.prepared.input.instruction.body) {
            Error(_) ->
              GoalExecutionFailure("dispatch", "non-utf8 request payload")
            Ok(payload_text) ->
              case values.parse_wire(payload_text) {
                Error(_) ->
                  GoalExecutionFailure("dispatch", "invalid request payload")
                Ok(json.JsonValueObj(members)) ->
                  case
                    list.key_find(members, "site"),
                    list.key_find(members, "operation"),
                    list.key_find(members, "effect"),
                    list.key_find(members, "inputs")
                  {
                    Ok(json.JsonValueStr(site_id)),
                      Ok(json.JsonValueStr(op_id)),
                      Ok(json.JsonValueStr(effect)),
                      Ok(json.JsonValueObj(in_members))
                    -> {
                      let outcome =
                        dispatch(SiteCall(
                          recipe_id,
                          site_id,
                          op_id,
                          effect,
                          option.from_result(list.key_find(in_members, "params")),
                          option.from_result(list.key_find(in_members, "input")),
                        ))
                      let envelope =
                        json.JsonValueObj([
                          #("outcome", json.JsonValueStr(outcome.outcome_id)),
                          #("outputs", json.JsonValueObj(outcome.outputs)),
                        ])
                      case values.encode_wire(envelope) {
                        Error(_) ->
                          GoalExecutionFailure(
                            "dispatch",
                            "failed to encode response",
                          )
                        Ok(resp_text) -> {
                          let raw_resp =
                            network.RawHttpResponse(
                              200,
                              [],
                              bit_array.from_string(resp_text),
                            )
                          let obs =
                            network.ResponseObservation(
                              attempt,
                              started.handle,
                              network.NoSource,
                              raw_resp,
                              network.LibraryObserved,
                              network.EffectOccurred(network.EffectWitness(
                                attempt,
                                network.Adapter,
                                network.OpaqueEvidence("goal-dispatch"),
                              )),
                            )
                          let next =
                            runtime.resume(
                              execution,
                              runtime.Host(network.Delivered(0, obs)),
                            )
                          drive_loop(recipe_id, next, dispatch, handle_seq)
                        }
                      }
                    }
                    _, _, _, _ ->
                      GoalExecutionFailure(
                        "dispatch",
                        "malformed dispatch payload",
                      )
                  }
                Ok(_) ->
                  GoalExecutionFailure("dispatch", "payload must be object")
              }
          }
        }
      }
  }
}

fn ports_to_pairs(
  ports: List(#(plan.PortId, types.SlotValue(json.JsonValue))),
) -> List(#(String, json.JsonValue)) {
  list.filter_map(ports, fn(item) {
    case item.1 {
      types.Present(v) -> Ok(#(item.0.value, v))
      types.Null -> Ok(#(item.0.value, json.JsonValueNull))
      types.Absent -> Error(Nil)
    }
  })
}

fn slot_to_json(slot: types.SlotValue(json.JsonValue)) -> json.JsonValue {
  case slot {
    types.Present(v) -> v
    types.Null | types.Absent -> json.JsonValueNull
  }
}

fn slot_to_option(
  slot: types.SlotValue(json.JsonValue),
) -> Option(json.JsonValue) {
  case slot {
    types.Present(v) -> Some(v)
    types.Null -> Some(json.JsonValueNull)
    types.Absent -> None
  }
}

fn to_outcome_values(
  sig: plan.FunctionSignature,
  outcome: SiteOutcome,
) -> Result(runtime.OutcomeValues, runtime.ExecutionFailure) {
  let outcome_id = plan.OutcomeId(outcome.outcome_id)
  case list.find(sig.outcomes, fn(c) { c.id == outcome_id }) {
    Error(_) ->
      Error(runtime.InvalidOutcome(
        plan.SiteId(sig.reference.identity),
        outcome_id,
      ))
    Ok(contract) -> {
      let port_values =
        list.map(contract.value_ports, fn(port) {
          let slot = case list.key_find(outcome.outputs, port.id.value) {
            Error(_) -> types.Absent
            Ok(json.JsonValueNull) -> types.Null
            Ok(v) -> types.Present(v)
          }
          #(port.id, slot)
        })
      Ok(runtime.OutcomeValues(outcome_id, port_values))
    }
  }
}
