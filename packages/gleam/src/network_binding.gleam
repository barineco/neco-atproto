import gleam/erlang/process
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import necoherence/network_effect as effect
import necoherence_http_adapter as http_adapter

pub const retry_rule_set = "neco-atproto-retry-rules@1"

pub type OperationDescriptor {
  OperationDescriptor(id: String, method: String, path: String, auth: String)
}

pub type RetryRule {
  RetryRule(operation_id: String, instruction_digest: String, auth: String)
}

pub type RetryRuleSet {
  RetryRuleSet(version: String, rules: List(RetryRule))
}

pub const production_retry_rules = RetryRuleSet(retry_rule_set, [])

pub type CausalIdentity {
  CausalIdentity(
    attempt: effect.AttemptIdentity,
    instruction_digest: String,
    handle: effect.ExecutionHandle,
  )
}

pub type OperationExecution {
  OperationExecution(
    state: effect.NetworkState,
    terminal: effect.NetworkTerminal,
    ledger_record_count: Int,
    issued_command_count: Int,
    causal_identity: CausalIdentity,
  )
}

pub type NetworkBindingError {
  ReducerRejected(effect.NetworkFailure)
  AdapterUnavailable
  UnexpectedNetworkStep
  InvalidAbsoluteTarget
}

pub type OperationExecutor {
  OperationExecutor(
    endpoint: String,
    run: fn(String, effect.HttpWireInstruction) ->
      Result(OperationExecution, NetworkBindingError),
  )
}

pub fn endpoint(executor: OperationExecutor) -> String {
  executor.endpoint
}

pub fn execute(
  executor: OperationExecutor,
  operation_id: String,
  instruction: effect.HttpWireInstruction,
) -> Result(OperationExecution, NetworkBindingError) {
  executor.run(operation_id, instruction)
}

pub fn execute_network_operation(
  descriptor: OperationDescriptor,
  executor: OperationExecutor,
  headers: List(effect.RawHeaderField),
  body: BitArray,
) -> Result(OperationExecution, NetworkBindingError) {
  use target <- result.try(absolute_target(executor.endpoint, descriptor.path))
  let instruction =
    effect.HttpWireInstruction(descriptor.method, target, headers, body)
  execute(executor, descriptor.id, instruction)
}

pub fn retry_permission(
  rule_set: RetryRuleSet,
  descriptor: OperationDescriptor,
  logical: effect.RequestIdentity,
  from: effect.AttemptIdentity,
  instruction: effect.HttpWireInstruction,
) -> effect.RetryPermission {
  let digest = instruction_digest(instruction)
  let matched =
    list.any(rule_set.rules, fn(rule) {
      rule.operation_id == descriptor.id
      && rule.instruction_digest == digest
      && rule.auth == descriptor.auth
    })
  case matched {
    False ->
      effect.RetryDenied(
        logical,
        from,
        effect.OpaqueEvidence(
          rule_set.version
          <> ":"
          <> descriptor.id
          <> ":"
          <> digest
          <> ":missing-rule",
        ),
      )
    True -> {
      let next_attempt = effect.AttemptIdentity(logical, from.ordinal + 1)
      let authorization =
        effect.RetryAuthorization(
          logical,
          from,
          next_attempt,
          effect.OpaqueEvidence(
            rule_set.version <> ":" <> descriptor.id <> ":" <> digest,
          ),
        )
      effect.RetryAllowed(authorization)
    }
  }
}

pub fn http_executor(
  endpoint: String,
  provenance: String,
  configuration: effect.HostConfiguration,
) -> OperationExecutor {
  let normalized = case string_ends_with(endpoint, "/") {
    True -> string_drop_end(endpoint, 1)
    False -> endpoint
  }
  OperationExecutor(normalized, fn(operation_id, instruction) {
    run_http(operation_id, provenance, configuration, instruction)
  })
}

fn run_http(
  operation_id: String,
  provenance: String,
  configuration: effect.HostConfiguration,
  instruction: effect.HttpWireInstruction,
) -> Result(OperationExecution, NetworkBindingError) {
  let attempt =
    effect.AttemptIdentity(
      effect.request_identity(operation_id, provenance, 0),
      0,
    )
  let input = effect.AttemptInput(attempt, instruction, None, configuration)
  case effect.prepare(effect.empty_state(), input) {
    effect.PrepareRejected(_, failure) -> Error(ReducerRejected(failure))
    effect.PreparedResult(prepared_state, prepared) ->
      case effect.send_command(prepared_state, prepared) {
        effect.CommandRejected(_, failure) -> Error(ReducerRejected(failure))
        effect.CommandReady(command_state, command) ->
          case http_adapter.start(command) {
            http_adapter.StartFailed(failure, status) ->
              finish_start(
                command_state,
                prepared,
                effect.StartFailed(failure, status),
                attempt,
                instruction,
              )
            http_adapter.Started(execution) ->
              finish_started(
                command_state,
                prepared,
                execution,
                attempt,
                instruction,
              )
          }
      }
  }
}

fn finish_start(
  state: effect.NetworkState,
  prepared: effect.PreparedAttempt,
  observation: effect.StartObservation,
  attempt: effect.AttemptIdentity,
  instruction: effect.HttpWireInstruction,
) -> Result(OperationExecution, NetworkBindingError) {
  case effect.observe_start(state, prepared, observation) {
    effect.TerminalStep(terminal_state, settled) ->
      Ok(record_execution(
        terminal_state,
        settled.terminal,
        attempt,
        instruction,
        settled.handle,
      ))
    effect.NetworkRejected(_, failure) -> Error(ReducerRejected(failure))
    _ -> Error(UnexpectedNetworkStep)
  }
}

fn finish_started(
  state: effect.NetworkState,
  prepared: effect.PreparedAttempt,
  execution: http_adapter.Execution,
  attempt: effect.AttemptIdentity,
  instruction: effect.HttpWireInstruction,
) -> Result(OperationExecution, NetworkBindingError) {
  let handle = http_adapter.handle(execution)
  case
    effect.observe_start(
      state,
      prepared,
      effect.StartedObservation(attempt, handle),
    )
  {
    effect.StartedStep(started_state, _) ->
      poll(started_state, execution, attempt, instruction)
    effect.NetworkRejected(_, failure) -> Error(ReducerRejected(failure))
    _ -> Error(UnexpectedNetworkStep)
  }
}

fn poll(
  state: effect.NetworkState,
  execution: http_adapter.Execution,
  attempt: effect.AttemptIdentity,
  instruction: effect.HttpWireInstruction,
) -> Result(OperationExecution, NetworkBindingError) {
  use observation <- result.try(
    http_adapter.observe(execution)
    |> result.map_error(fn(_) { AdapterUnavailable }),
  )
  case effect.observe(state, observation) {
    effect.PendingStep(next, _) -> {
      process.sleep(1)
      poll(next, execution, attempt, instruction)
    }
    effect.TerminalStep(next, settled) ->
      Ok(record_execution(
        next,
        settled.terminal,
        attempt,
        instruction,
        settled.handle,
      ))
    effect.NetworkRejected(_, failure) -> Error(ReducerRejected(failure))
    _ -> Error(UnexpectedNetworkStep)
  }
}

fn record_execution(
  state: effect.NetworkState,
  terminal: effect.NetworkTerminal,
  attempt: effect.AttemptIdentity,
  instruction: effect.HttpWireInstruction,
  handle: Option(effect.ExecutionHandle),
) -> OperationExecution {
  let selected_handle = case handle {
    Some(value) -> value
    None -> effect.ExecutionHandle("pre-handle")
  }
  OperationExecution(
    state,
    terminal,
    list_length(effect.network_attempts(state)),
    1,
    CausalIdentity(
      attempt,
      instruction_digest(instruction),
      selected_handle,
    ),
  )
}

pub fn absolute_target(
  endpoint: String,
  path: String,
) -> Result(String, NetworkBindingError) {
  case
    string_starts_with(path, "http://") || string_starts_with(path, "https://")
  {
    True -> Ok(path)
    False ->
      case
        string_starts_with(path, "/")
        && {
          string_starts_with(endpoint, "http://")
          || string_starts_with(endpoint, "https://")
        }
      {
        True -> Ok(endpoint <> path)
        False -> Error(InvalidAbsoluteTarget)
      }
  }
}

@external(erlang, "network_binding_ffi", "instruction_digest")
pub fn instruction_digest(instruction: effect.HttpWireInstruction) -> String

@external(erlang, "network_binding_ffi", "string_ends_with")
fn string_ends_with(value: String, suffix: String) -> Bool

@external(erlang, "network_binding_ffi", "string_drop_end")
fn string_drop_end(value: String, count: Int) -> String

@external(erlang, "network_binding_ffi", "string_starts_with")
fn string_starts_with(value: String, prefix: String) -> Bool

@external(erlang, "network_binding_ffi", "list_length")
fn list_length(values: List(a)) -> Int
