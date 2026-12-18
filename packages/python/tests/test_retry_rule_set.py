"""Tests for the generated RetryRuleSet mechanism against a real loopback peer."""
from __future__ import annotations

import socket
import threading

from necoherence import network_effect as ne
from necoherence_http_adapter import HttpHostAdapter

from neco_atproto import wire
from neco_atproto.network_binding import (
    DirectAuth,
    HttpNetworkExecutor,
    PRODUCTION_RETRY_RULES,
    RETRY_RULE_SET,
    RetryRule,
    RetryRuleSet,
    executeNetworkOperation,
    instruction_digest,
    operationDescriptor,
    retryPermission,
)


def _peer(rounds: int) -> tuple[threading.Thread, list[int], str]:
    """Starts a raw loopback peer that answers `rounds` connections with a fixed
    `resolveHandle` response and counts the requests it actually received."""
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(rounds + 1)
    port = listener.getsockname()[1]
    received = [0]

    def serve() -> None:
        for _ in range(rounds):
            connection, _ = listener.accept()
            request = connection.recv(4096)
            assert request.startswith(
                b"GET /xrpc/com.atproto.identity.resolveHandle?handle=alice.test HTTP/1.1"
            )
            body = b'{"did":"did:plc:alice"}'
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\n\r\n"
                + body
            )
            connection.close()
            received[0] += 1
        listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return thread, received, f"http://127.0.0.1:{port}"


def _execute_first_attempt(endpoint: str):
    configuration = ne.HostConfiguration(1024, 1024)
    executor = HttpNetworkExecutor(
        endpoint, "pack-python-retry-rule-set-test@1", configuration
    )
    descriptor = operationDescriptor("com.atproto.identity.resolveHandle")
    result = executeNetworkOperation(
        descriptor,
        {"handle": "alice.test"},
        DirectAuth.none(),
        executor,
    )
    return descriptor, result


def test_public_operation_denied_by_empty_production_rule_set_and_peer_sees_one_request() -> None:
    thread, received, endpoint = _peer(1)
    descriptor, result = _execute_first_attempt(endpoint)
    op = wire.operation_value(descriptor["descriptor_id"])
    assert isinstance(op, wire.OperationValue)
    decoded = wire.decode_output(op, result.content_type, result.body)
    assert isinstance(decoded, wire.DecodedOutput)
    assert isinstance(decoded.json_value, dict)
    assert decoded.json_value["did"] == "did:plc:alice"
    assert decoded.value.did == "did:plc:alice"
    record = ne.network_attempts(result.execution.state)[0]

    # (b) the operation has no owner rule in the empty production rule set: denied,
    # and since we never retry the peer never sees a second request.
    permission = retryPermission(
        PRODUCTION_RETRY_RULES,
        descriptor,
        record.input.attempt.logical,
        record.input.attempt,
        record.input.instruction,
    )
    assert isinstance(permission, ne.RetryDenied)
    assert RETRY_RULE_SET in permission.evidence.value
    assert "missing-rule" in permission.evidence.value

    thread.join(timeout=2)
    assert received[0] == 1


def test_matching_rule_allows_retry_and_adapter_dispatches_second_attempt() -> None:
    # (a) with a rule set containing one rule for this operation, a settled attempt
    # followed by retryPermission -> retry -> send_command -> adapter start must
    # dispatch ordinal 1 and the peer must receive a second real request.
    thread, received, endpoint = _peer(2)
    descriptor, result = _execute_first_attempt(endpoint)
    record = ne.network_attempts(result.execution.state)[0]
    digest = instruction_digest(record.input.instruction)
    rule_set = RetryRuleSet(
        "pack-python-retry-rule-set-test-rules@1",
        (RetryRule(descriptor["descriptor_id"], digest, descriptor["auth"]),),
    )

    permission = retryPermission(
        rule_set,
        descriptor,
        record.input.attempt.logical,
        record.input.attempt,
        record.input.instruction,
    )
    assert isinstance(permission, ne.RetryAllowed)
    assert permission.authorization.next.ordinal == 1

    retry_request = ne.RetryRequest(
        permission,
        record.input.instruction,
        record.input.deadline,
        record.input.configuration,
    )
    retried = ne.retry(result.execution.state, retry_request)
    assert isinstance(retried, ne.Prepared)
    assert len(ne.network_attempts(retried.state)) == 2
    assert ne.network_attempts(retried.state)[1].input.attempt.ordinal == 1

    command_result = ne.send_command(retried.state, retried.prepared)
    assert isinstance(command_result, ne.CommandReady)
    adapter = HttpHostAdapter()
    start = adapter.start(command_result.command)
    started_result = ne.observe_start(
        command_result.state, retried.prepared, start
    )
    if isinstance(started_result, ne.NetworkTerminalResult):
        settled = started_result.settled
    else:
        assert isinstance(started_result, ne.NetworkStarted)
        state = started_result.state
        started = started_result.started
        while True:
            observed = ne.observe(state, adapter.observe(started))
            if isinstance(observed, ne.NetworkPending):
                state = observed.state
                continue
            assert isinstance(observed, ne.NetworkTerminalResult)
            settled = observed.settled
            break
    assert isinstance(settled.terminal.outcome, ne.Response)
    assert settled.prepared.input.attempt.ordinal == 1

    thread.join(timeout=2)
    assert received[0] == 2


def test_changing_only_operation_kind_does_not_create_permission_under_empty_rule_set() -> None:
    # (c) flipping the descriptor's query/procedure tag alone, with the rule set
    # still empty, must never create permission.
    thread, received, endpoint = _peer(1)
    descriptor, result = _execute_first_attempt(endpoint)
    record = ne.network_attempts(result.execution.state)[0]
    flipped_kind = dict(descriptor)
    flipped_kind["kind"] = "procedure" if descriptor["kind"] == "query" else "query"

    permission = retryPermission(
        PRODUCTION_RETRY_RULES,
        flipped_kind,
        record.input.attempt.logical,
        record.input.attempt,
        record.input.instruction,
    )
    assert isinstance(permission, ne.RetryDenied)

    thread.join(timeout=2)
    assert received[0] == 1


def test_rule_with_mismatched_instruction_digest_does_not_match() -> None:
    # (d) a rule bound to a different instruction (same operation and auth,
    # different digest) must not match the actual, unmutated instruction.
    thread, received, endpoint = _peer(1)
    descriptor, result = _execute_first_attempt(endpoint)
    record = ne.network_attempts(result.execution.state)[0]
    mutated = ne.HttpWireInstruction(
        record.input.instruction.method,
        record.input.instruction.target + "&mutated=1",
        record.input.instruction.headers,
        record.input.instruction.body,
    )
    rule_set = RetryRuleSet(
        "pack-python-retry-rule-set-test-rules@1",
        (
            RetryRule(
                descriptor["descriptor_id"],
                instruction_digest(mutated),
                descriptor["auth"],
            ),
        ),
    )

    permission = retryPermission(
        rule_set,
        descriptor,
        record.input.attempt.logical,
        record.input.attempt,
        record.input.instruction,
    )
    assert isinstance(permission, ne.RetryDenied)
    assert "pack-python-retry-rule-set-test-rules@1" in permission.evidence.value
    assert "missing-rule" in permission.evidence.value

    thread.join(timeout=2)
    assert received[0] == 1
