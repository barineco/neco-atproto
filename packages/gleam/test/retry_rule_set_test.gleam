import gleam/erlang/process
import gleam/int
import gleam/list
import gleam/option.{None}
import gleam/string
import necoherence/network_effect as network_effect
import necoherence_http_adapter as http_adapter
import network_binding

pub type Peer

@external(erlang, "retry_rule_set_peer_ffi", "peer_start")
fn peer_start(rounds: Int) -> #(Peer, Int)

@external(erlang, "retry_rule_set_peer_ffi", "peer_join")
fn peer_join(peer: Peer) -> Int

fn resolve_handle_descriptor() -> network_binding.OperationDescriptor {
  network_binding.OperationDescriptor(
    "com.atproto.identity.resolveHandle",
    "GET",
    "/xrpc/com.atproto.identity.resolveHandle?handle=alice.test",
    "none",
  )
}

fn execute_first_attempt(
  endpoint: String,
) -> #(network_binding.OperationDescriptor, network_binding.OperationExecution) {
  let configuration = network_effect.HostConfiguration(1024, 1024, None, None)
  let executor =
    network_binding.http_executor(
      endpoint,
      "pack-gleam-retry-rule-set-test@1",
      configuration,
    )
  let descriptor = resolve_handle_descriptor()
  let assert Ok(execution) =
    network_binding.execute_network_operation(descriptor, executor, [], <<>>)
  #(descriptor, execution)
}

pub fn public_operation_denied_by_empty_production_rule_set_test() {
  let #(peer, port) = peer_start(1)
  let endpoint = "http://127.0.0.1:" <> int.to_string(port)
  let #(descriptor, execution) = execute_first_attempt(endpoint)
  let assert [record] = network_effect.network_attempts(execution.state)

  let permission =
    network_binding.retry_permission(
      network_binding.production_retry_rules,
      descriptor,
      record.input.attempt.logical,
      record.input.attempt,
      record.input.instruction,
    )
  let assert network_effect.RetryDenied(_, _, evidence) = permission
  let assert True =
    string.contains(evidence.value, network_binding.retry_rule_set)
  let assert True = string.contains(evidence.value, "missing-rule")

  let assert 1 = peer_join(peer)
}

pub fn matching_rule_allows_retry_and_dispatches_second_attempt_test() {
  let #(peer, port) = peer_start(2)
  let endpoint = "http://127.0.0.1:" <> int.to_string(port)
  let #(descriptor, execution) = execute_first_attempt(endpoint)
  let assert [record] = network_effect.network_attempts(execution.state)
  let digest = network_binding.instruction_digest(record.input.instruction)
  let rule_set =
    network_binding.RetryRuleSet("pack-gleam-retry-rule-set-test-rules@1", [
      network_binding.RetryRule(descriptor.id, digest, descriptor.auth),
    ])

  let permission =
    network_binding.retry_permission(
      rule_set,
      descriptor,
      record.input.attempt.logical,
      record.input.attempt,
      record.input.instruction,
    )
  let assert network_effect.RetryAllowed(authorization) = permission
  let assert 1 = authorization.next.ordinal

  let retry_request =
    network_effect.RetryRequest(
      permission,
      record.input.instruction,
      record.input.deadline,
      record.input.configuration,
    )
  let assert network_effect.PreparedResult(retried_state, prepared) =
    network_effect.retry(execution.state, retry_request)
  let assert 2 = list.length(network_effect.network_attempts(retried_state))

  let assert network_effect.CommandReady(command_state, command) =
    network_effect.send_command(retried_state, prepared)
  let assert http_adapter.Started(started_execution) =
    http_adapter.start(command)
  let started_handle = http_adapter.handle(started_execution)
  let settled = case
    network_effect.observe_start(
      command_state,
      prepared,
      network_effect.StartedObservation(prepared.input.attempt, started_handle),
    )
  {
    network_effect.TerminalStep(_, settled) -> settled
    network_effect.StartedStep(state, _) ->
      poll_until_settled(state, started_execution)
    _ -> panic as "unexpected retry start step"
  }
  let assert network_effect.Response(_, _) = settled.terminal.outcome
  let assert 1 = settled.prepared.input.attempt.ordinal

  let assert 2 = peer_join(peer)
}

fn poll_until_settled(
  state: network_effect.NetworkState,
  started_execution: http_adapter.Execution,
) -> network_effect.SettledAttempt {
  let assert Ok(observation) = http_adapter.observe(started_execution)
  case network_effect.observe(state, observation) {
    network_effect.TerminalStep(_, settled) -> settled
    network_effect.PendingStep(next, _) -> {
      process.sleep(1)
      poll_until_settled(next, started_execution)
    }
    _ -> panic as "unexpected retry poll step"
  }
}

pub fn kind_flip_alone_creates_no_permission_test() {
  let #(peer, port) = peer_start(1)
  let endpoint = "http://127.0.0.1:" <> int.to_string(port)
  let #(descriptor, execution) = execute_first_attempt(endpoint)
  let assert [record] = network_effect.network_attempts(execution.state)
  let flipped_method =
    network_binding.OperationDescriptor(
      descriptor.id,
      case descriptor.method {
        "GET" -> "POST"
        _ -> "GET"
      },
      descriptor.path,
      descriptor.auth,
    )

  let permission =
    network_binding.retry_permission(
      network_binding.production_retry_rules,
      flipped_method,
      record.input.attempt.logical,
      record.input.attempt,
      record.input.instruction,
    )
  let assert network_effect.RetryDenied(_, _, _) = permission

  let assert 1 = peer_join(peer)
}

pub fn mismatched_instruction_digest_does_not_match_test() {
  let #(peer, port) = peer_start(1)
  let endpoint = "http://127.0.0.1:" <> int.to_string(port)
  let #(descriptor, execution) = execute_first_attempt(endpoint)
  let assert [record] = network_effect.network_attempts(execution.state)
  let original = record.input.instruction
  let mutated =
    network_effect.HttpWireInstruction(
      original.method,
      original.target <> "&mutated=1",
      original.headers,
      original.body,
    )
  let rule_set =
    network_binding.RetryRuleSet("pack-gleam-retry-rule-set-test-rules@1", [
      network_binding.RetryRule(
        descriptor.id,
        network_binding.instruction_digest(mutated),
        descriptor.auth,
      ),
    ])

  let permission =
    network_binding.retry_permission(
      rule_set,
      descriptor,
      record.input.attempt.logical,
      record.input.attempt,
      record.input.instruction,
    )
  let assert network_effect.RetryDenied(_, _, evidence) = permission
  let assert True =
    string.contains(evidence.value, "pack-gleam-retry-rule-set-test-rules@1")
  let assert True = string.contains(evidence.value, "missing-rule")

  let assert 1 = peer_join(peer)
}
