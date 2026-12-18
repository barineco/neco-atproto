# SPDX-FileCopyrightText: 2026 barineco
# SPDX-License-Identifier: MIT

from __future__ import annotations

from collections.abc import Callable
import json
import threading
from typing import Any

from necoherence import network_effect as ne
from necoherence.request_progression import ExecutionHandle, RequestIdentity
import pytest

from neco_atproto import (
    CLIENT_SESSION_FAILURE_KINDS,
    Accepted,
    AtprotoClient,
    ClientError,
    NotSent,
    NotSentCause,
    Rejected,
    RestoreSessionInput,
    Unknown,
    goals,
)
from neco_atproto.network_binding import CausalIdentity, OperationExecution, OperationExecutor
from neco_atproto.session_state import (
    AccessSession,
    CasSuccess,
    CasSuperseded,
    ConsumedRefresh,
    SessionHolder,
    UnavailableRefresh,
)


def _sample_execution(
    operation_id: str,
    outcome: ne.ResponseOutcome,
    handle: str | None,
) -> OperationExecution:
    attempt = ne.AttemptIdentity(RequestIdentity(operation_id, "session-state-test@1", 0), 0)
    exec_handle = ExecutionHandle(handle) if handle is not None else None
    return OperationExecution(
        state=ne.empty_network_state(),
        terminal=ne.NetworkTerminal(
            outcome=outcome,
            effect=ne.Unknown(ne.UnknownEffectReason.HOST_FAILURE),
        ),
        ledger_record_count=1,
        issued_command_count=1,
        causal_identity=CausalIdentity(attempt=attempt, instruction_digest="00", handle=exec_handle),
    )


def _json_response(status: int, payload: object | None) -> ne.Response:
    body = b"" if payload is None else json.dumps(payload).encode("utf-8")
    return ne.Response(
        response=ne.RawHttpResponse(
            status=status,
            headers=(ne.RawHeaderField("content-type", b"application/json"),),
            body=body,
        ),
        provenance=ne.HeaderProvenance.LIBRARY_NORMALIZED,
    )


def _text_response(status: int, text: str) -> ne.Response:
    return ne.Response(
        response=ne.RawHttpResponse(
            status=status,
            headers=(ne.RawHeaderField("content-type", b"text/plain"),),
            body=text.encode("utf-8"),
        ),
        provenance=ne.HeaderProvenance.LIBRARY_NORMALIZED,
    )


def _start_failed_execution(operation_id: str) -> OperationExecution:
    attempt = ne.AttemptIdentity(RequestIdentity(operation_id, "session-state-test@1", 0), 0)
    return _sample_execution(
        operation_id,
        ne.Failed(
            ne.NetworkHostFailure(
                attempt=attempt,
                stage=ne.HostStage.START,
                configuration=ne.HostConfiguration(1024, 1024),
                cause=ne.ExecutionStartFailed(),
            )
        ),
        None,
    )


def _auth_header(instruction: ne.HttpWireInstruction) -> str | None:
    for field in instruction.headers:
        if field.name.lower() == "authorization":
            return bytes(field.value).decode("utf-8")
    return None


class _ScriptedExecutor(OperationExecutor):
    def __init__(
        self,
        handler: Callable[[str, ne.HttpWireInstruction, int], OperationExecution],
    ) -> None:
        self._handler = handler
        self._lock = threading.Lock()
        self.requests: list[tuple[str, str | None]] = []

    @property
    def endpoint(self) -> str:
        return "https://pds.example"

    def execute(self, operation_id: str, instruction: ne.HttpWireInstruction) -> OperationExecution:
        with self._lock:
            index = len(self.requests)
            self.requests.append((operation_id, _auth_header(instruction)))
        return self._handler(operation_id, instruction, index)


def test_transitions() -> None:
    noop = _ScriptedExecutor(lambda _op, _inst, _idx: _sample_execution("unused", _json_response(200, {}), "0"))
    client = AtprotoClient("https://pds.example", executor=noop)

    absent_ref = client.refresh_session_exchange()
    assert isinstance(absent_ref, NotSent)
    assert absent_ref.failure.cause == NotSentCause.MISSING_CREDENTIAL
    absent_del = client.delete_session_exchange()
    assert isinstance(absent_del, NotSent)
    assert absent_del.failure.cause == NotSentCause.MISSING_CREDENTIAL
    absent_recipe = client.run_recipe("session.current.refresh", {})
    assert isinstance(absent_recipe, goals.GoalExecutionFailure)
    assert isinstance(absent_recipe.cause, ClientError)
    assert absent_recipe.cause.kind == "missing_session"
    assert len(noop.requests) == 0

    bearer = client.with_bearer("did:plc:alice", "alice.test", "acc-secret")
    assert bearer.session is not None
    assert bearer.session.access_jwt == "acc-secret"
    assert isinstance(bearer.refresh_session_exchange(), NotSent)
    assert isinstance(bearer.delete_session_exchange(), NotSent)
    assert len(noop.requests) == 0

    cleared = bearer.without_session()
    assert cleared.session is None

    def seq_handler(op: str, _inst: ne.HttpWireInstruction, idx: int) -> OperationExecution:
        if idx == 0:
            return _sample_execution(
                op,
                _json_response(
                    200,
                    {"did": "did:plc:alice", "handle": "alice.test", "accessJwt": "acc-2", "refreshJwt": "ref-2"},
                ),
                "h0",
            )
        return _sample_execution(op, _json_response(400, {"error": "ExpiredToken"}), "h1")

    seq_exec = _ScriptedExecutor(seq_handler)
    restored = AtprotoClient("https://pds.example", executor=seq_exec).restore_session(
        RestoreSessionInput(did="did:plc:alice", handle="alice.test", access_jwt="acc-1", refresh_token="ref-1")
    )
    accepted = restored.refresh_session_exchange()
    assert isinstance(accepted, Accepted)
    next_client, next_session = accepted.value
    assert next_client is restored
    assert next_session.access_jwt == "acc-2"
    assert not hasattr(next_session, "refresh_credential")

    rejected = restored.refresh_session_exchange()
    assert isinstance(rejected, Rejected)
    assert seq_exec.requests[1][1] == "Bearer ref-2"

    after_rejected = restored.refresh_session_exchange()
    assert isinstance(after_rejected, NotSent)
    assert after_rejected.failure.cause == NotSentCause.REFRESH_CONSUMED
    after_rejected_del = restored.delete_session_exchange()
    assert isinstance(after_rejected_del, NotSent)
    assert after_rejected_del.failure.cause == NotSentCause.REFRESH_CONSUMED
    assert len(seq_exec.requests) == 2

    del_exec = _ScriptedExecutor(lambda op, _inst, _idx: _sample_execution(op, _json_response(200, None), "d1"))
    del_client = AtprotoClient("https://pds.example", executor=del_exec).restore_session(
        RestoreSessionInput(did="did:plc:alice", handle="alice.test", access_jwt="acc-3", refresh_token="ref-3")
    )
    del_res = del_client.delete_session_exchange()
    assert isinstance(del_res, Accepted)
    assert del_client.session is None
    assert del_exec.requests[0][1] == "Bearer ref-3"

    unknown_exec = _ScriptedExecutor(
        lambda op, _inst, _idx: _sample_execution(op, _json_response(502, {"error": "BadGateway"}), "u1")
    )
    unknown_client = AtprotoClient("https://pds.example", executor=unknown_exec).restore_session(
        RestoreSessionInput(did="did:plc:alice", handle="alice.test", access_jwt="acc-u", refresh_token="ref-u")
    )
    assert isinstance(unknown_client.refresh_session_exchange(), Unknown)
    after_unknown = unknown_client.refresh_session_exchange()
    assert isinstance(after_unknown, NotSent)
    assert after_unknown.failure.cause == NotSentCause.REFRESH_CONSUMED

    login_outcomes = [
        lambda op: _sample_execution(op, _json_response(400, {"error": "AccountTakedown"}), "l0"),
        lambda op: _sample_execution(op, _text_response(502, "bad gateway"), "l1"),
        lambda op: _sample_execution(op, _json_response(200, {"did": "did:plc:alice"}), "l2"),
        lambda op: _start_failed_execution(op),
    ]
    login_exec = _ScriptedExecutor(lambda op, _inst, idx: login_outcomes[idx](op))
    login_client = AtprotoClient("https://pds.example", executor=login_exec)
    for expected_kind in ("xrpc_error", "status", "response_shape", "transport"):
        with pytest.raises(ClientError) as err:
            login_client.login("alice.test", "pw")
        assert err.value.kind == expected_kind
        if expected_kind == "response_shape":
            assert err.value.session_kind() == "schema"
            assert err.value.detail.kind == "schema"
            assert err.value.detail.operation == "com.atproto.server.createSession"
        assert login_client.session is None


def test_send_time() -> None:
    holder: list[AtprotoClient] = []
    send_time_exchange: list[Any] = []
    send_time_recipe: list[Any] = []

    def handler(op: str, _inst: ne.HttpWireInstruction, idx: int) -> OperationExecution:
        if idx == 0:
            send_time_exchange.append(holder[0].refresh_session_exchange())
            send_time_recipe.append(holder[0].run_recipe("session.current.refresh", {}))
            return _sample_execution(
                op,
                _json_response(
                    200,
                    {"did": "did:plc:alice", "handle": "alice.test", "accessJwt": "acc-2", "refreshJwt": "ref-2"},
                ),
                "h0",
            )
        return _sample_execution(op, _json_response(200, None), "unused")

    exec_one = _ScriptedExecutor(handler)
    client = AtprotoClient("https://pds.example", executor=exec_one).restore_session(
        RestoreSessionInput(did="did:plc:alice", handle="alice.test", access_jwt="acc-1", refresh_token="ref-1")
    )
    holder.append(client)
    res = client.refresh_session_exchange()
    assert isinstance(res, Accepted)
    assert isinstance(send_time_exchange[0], NotSent)
    assert send_time_exchange[0].failure.cause == NotSentCause.REFRESH_CONSUMED
    assert isinstance(send_time_recipe[0], goals.GoalExecutionFailure)
    assert isinstance(send_time_recipe[0].cause, ClientError)
    assert send_time_recipe[0].cause.kind == "refresh_consumed"
    assert len(exec_one.requests) == 1

    def restore_handler(op: str, _inst: ne.HttpWireInstruction, idx: int) -> OperationExecution:
        if idx == 0:
            return _start_failed_execution(op)
        return _sample_execution(
            op,
            _json_response(
                200,
                {"did": "did:plc:alice", "handle": "alice.test", "accessJwt": "acc-restored", "refreshJwt": "ref-new"},
            ),
            "h2",
        )

    restore_exec = _ScriptedExecutor(restore_handler)
    restore_client = AtprotoClient("https://pds.example", executor=restore_exec).restore_session(
        RestoreSessionInput(did="did:plc:alice", handle="alice.test", access_jwt="acc-r", refresh_token="ref-r")
    )
    first_not_sent = restore_client.refresh_session_exchange()
    assert isinstance(first_not_sent, NotSent)
    assert first_not_sent.failure.cause == NotSentCause.EXECUTION_START_FAILED
    second_ok = restore_client.refresh_session_exchange()
    assert isinstance(second_ok, Accepted)
    assert restore_exec.requests[1][1] == "Bearer ref-r"


def test_fallback() -> None:
    exec_one = _ScriptedExecutor(
        lambda op, _inst, _idx: _sample_execution(op, _json_response(500, {"error": "ServerError"}), "s1")
    )
    bearer = AtprotoClient("https://pds.example", executor=exec_one).with_bearer(
        "did:plc:alice",
        "alice.test",
        "access-only-secret",
    )
    bearer_recipe = bearer.run_recipe("session.current.refresh", {})
    assert isinstance(bearer_recipe, goals.GoalExecutionFailure)
    assert isinstance(bearer_recipe.cause, ClientError)
    assert bearer_recipe.cause.kind == "missing_refresh_token"
    assert len(exec_one.requests) == 0

    consumed = AtprotoClient("https://pds.example", executor=exec_one).restore_session(
        RestoreSessionInput(
            did="did:plc:alice",
            handle="alice.test",
            access_jwt="access-consumed-secret",
            refresh_token="refresh-consumed-secret",
        )
    )
    assert isinstance(consumed.refresh_session_exchange(), Unknown)
    consumed_recipe = consumed.run_recipe("session.current.refresh", {})
    assert isinstance(consumed_recipe, goals.GoalExecutionFailure)
    assert isinstance(consumed_recipe.cause, ClientError)
    assert consumed_recipe.cause.kind == "refresh_consumed"
    assert all(auth != "Bearer access-only-secret" for _op, auth in exec_one.requests)
    assert all(auth != "Bearer access-consumed-secret" for _op, auth in exec_one.requests)
    assert len(exec_one.requests) == 1


def test_concurrent() -> None:
    entered = threading.Event()
    release = threading.Event()

    def handler(op: str, _inst: ne.HttpWireInstruction, _idx: int) -> OperationExecution:
        entered.set()
        assert release.wait(timeout=5.0)
        return _sample_execution(
            op,
            _json_response(
                200,
                {"did": "did:plc:alice", "handle": "alice.test", "accessJwt": "acc-2", "refreshJwt": "ref-2"},
            ),
            "c1",
        )

    exec_one = _ScriptedExecutor(handler)
    client = AtprotoClient("https://pds.example", executor=exec_one).restore_session(
        RestoreSessionInput(did="did:plc:alice", handle="alice.test", access_jwt="acc-1", refresh_token="ref-1")
    )

    first_out: list[Any] = []
    first_err: list[BaseException] = []

    def run_first() -> None:
        try:
            first_out.append(client.refresh_session_exchange())
        except BaseException as exc:
            first_err.append(exc)

    thread1 = threading.Thread(target=run_first, daemon=True)
    thread1.start()
    assert entered.wait(timeout=5.0)
    second = client.refresh_session_exchange()
    assert isinstance(second, NotSent)
    assert second.failure.cause == NotSentCause.REFRESH_CONSUMED
    release.set()
    thread1.join(timeout=5.0)
    assert not thread1.is_alive()
    assert not first_err
    assert len(first_out) == 1 and isinstance(first_out[0], Accepted)
    assert len(exec_one.requests) == 1


def test_concurrent_cas() -> None:
    entered = threading.Event()
    release = threading.Event()

    def login_handler(op: str, inst: ne.HttpWireInstruction, _idx: int) -> OperationExecution:
        body = json.loads(bytes(inst.body).decode("utf-8"))
        if body.get("identifier") == "first.test":
            entered.set()
            assert release.wait(timeout=5.0)
            return _sample_execution(
                op,
                _json_response(
                    200,
                    {"did": "did:plc:first", "handle": "first.test", "accessJwt": "acc-1", "refreshJwt": "ref-1"},
                ),
                "l1",
            )
        return _sample_execution(
            op,
            _json_response(
                200,
                {"did": "did:plc:second", "handle": "second.test", "accessJwt": "acc-2", "refreshJwt": "ref-2"},
            ),
            "l2",
        )

    login_exec = _ScriptedExecutor(login_handler)
    client = AtprotoClient("https://pds.example", executor=login_exec)
    t1_err: list[BaseException] = []

    def run_login_1() -> None:
        try:
            client.login("first.test", "pw1")
        except BaseException as exc:
            t1_err.append(exc)

    thread1 = threading.Thread(target=run_login_1, daemon=True)
    thread1.start()
    assert entered.wait(timeout=5.0)
    client.login("second.test", "pw2")
    release.set()
    thread1.join(timeout=5.0)
    assert not thread1.is_alive()
    assert len(t1_err) == 1
    assert isinstance(t1_err[0], ClientError)
    assert t1_err[0].kind == "session_superseded"
    assert client.session is not None
    assert client.session.did == "did:plc:second"


def test_login_receiver() -> None:
    def handler(op: str, _inst: ne.HttpWireInstruction, _idx: int) -> OperationExecution:
        if op == "com.atproto.server.createSession":
            return _sample_execution(
                op,
                _json_response(
                    200,
                    {"did": "did:plc:alice", "handle": "alice.test", "accessJwt": "acc-login", "refreshJwt": "ref-login"},
                ),
                "l1",
            )
        return _sample_execution(op, _json_response(200, {"did": "did:plc:alice", "handle": "alice.test"}), "p1")

    exec_one = _ScriptedExecutor(handler)
    receiver = AtprotoClient("https://pds.example", executor=exec_one)
    isolated = receiver.without_session()
    returned, session = receiver.login("alice.test", "secret")
    assert returned is receiver
    assert receiver.session == session
    assert isolated.session is None

    recipe_client = AtprotoClient("https://pds.example", executor=exec_one)
    recipe_res = recipe_client.run_recipe(
        "profile.current.with-login",
        {"login.input": {"identifier": "alice.test", "password": "secret"}},
    )
    assert isinstance(recipe_res, goals.GoalSuccess)
    assert recipe_client.session is not None
    assert recipe_client.session.access_jwt == "acc-login"
    assert not hasattr(recipe_client.session, "refresh_credential")


def test_closed_failure_kinds() -> None:
    assert CLIENT_SESSION_FAILURE_KINDS == (
        "missing_session",
        "missing_refresh_token",
        "refresh_consumed",
        "session_superseded",
        "refresh_via_recipe_only",
        "status",
        "schema",
        "transport",
    )

    anon = AtprotoClient("https://pds.example")
    with pytest.raises(ClientError) as missing_err:
        anon.create_post("blocked")
    assert missing_err.value.session_kind() == "missing_session"

    with pytest.raises(ClientError) as call_err:
        anon.call("com.atproto.server.refreshSession")
    assert call_err.value.session_kind() == "refresh_via_recipe_only"

    bearer = anon.with_bearer("did:plc:alice", "alice.test", "acc-only")
    bearer_res = bearer.run_recipe("session.current.refresh", {})
    assert isinstance(bearer_res, goals.GoalExecutionFailure)
    assert isinstance(bearer_res.cause, ClientError)
    assert bearer_res.cause.session_kind() == "missing_refresh_token"

    assert ClientError("session_superseded", "s").session_kind() == "session_superseded"
    assert ClientError("response_shape", "d").session_kind() == "schema"
    assert ClientError("invalid_endpoint", "e").session_kind() is None


def test_completed_result() -> None:
    def handler(op: str, _inst: ne.HttpWireInstruction, _idx: int) -> OperationExecution:
        if op == "com.atproto.server.createSession":
            return _sample_execution(
                op,
                _json_response(
                    200,
                    {
                        "did": "did:plc:alice",
                        "handle": "alice.test",
                        "accessJwt": "acc-secret-token",
                        "refreshJwt": "ref-secret-token",
                    },
                ),
                "s1",
            )
        return _sample_execution(
            op,
            _json_response(
                200,
                {
                    "did": "did:plc:alice",
                    "handle": "alice.test",
                    "accessJwt": "acc-2",
                    "refreshJwt": "ref-2",
                },
            ),
            "s2",
        )

    exec_one = _ScriptedExecutor(handler)
    client = AtprotoClient("https://pds.example", executor=exec_one)
    inner = client.http_dispatcher()

    def dispatch(call: goals.SiteCall) -> goals.SiteOutcome:
        if call.site_id == "login":
            return inner(call)
        client.login("bob.test", "pw2")
        return inner(
            goals.SiteCall(
                recipe_id=call.recipe_id,
                site_id=call.site_id,
                operation="com.atproto.server.refreshSession",
                effect="refresh-session",
                params=None,
                body=None,
            )
        )

    result = goals.execute_recipe(
        "profile.current.with-login",
        {"login.input": {"identifier": "alice.test", "password": "pw"}},
        dispatch,
    )
    assert isinstance(result, goals.GoalExecutionFailure)
    assert isinstance(result.cause, ClientError)
    assert result.cause.kind == "session_superseded"
    assert isinstance(result.detail, dict)
    completed = result.detail["completed_results"]
    assert len(completed) == 1
    assert isinstance(completed[0], goals.GoalSuccess)
    assert completed[0].goal_id == "login"
    assert isinstance(result.cause.detail, dict)
    assert len(result.cause.detail["completed_results"]) == 1
    assert "acc-secret-token" not in repr(result)
    assert "ref-secret-token" not in repr(result)


def test_generic_call() -> None:
    exec_one = _ScriptedExecutor(lambda _op, _inst, _idx: _sample_execution("unused", _json_response(200, {}), "0"))
    client = AtprotoClient("https://pds.example", executor=exec_one).restore_session(
        RestoreSessionInput(did="did:plc:alice", handle="alice.test", access_jwt="acc-1", refresh_token="ref-1")
    )
    for op in ("com.atproto.server.refreshSession", "com.atproto.server.deleteSession"):
        with pytest.raises(ClientError) as err:
            client.call(op)
        assert err.value.kind == "refresh_via_recipe_only"
    assert len(exec_one.requests) == 0


def test_work_revision() -> None:
    def handler(op: str, _inst: ne.HttpWireInstruction, idx: int) -> OperationExecution:
        if op == "com.atproto.server.createSession":
            return _sample_execution(
                op,
                _json_response(
                    200,
                    {"did": "did:plc:alice", "handle": "alice.test", "accessJwt": "acc-1", "refreshJwt": "ref-1"},
                ),
                f"w-{idx}",
            )
        if op == "com.atproto.server.refreshSession":
            return _sample_execution(
                op,
                _json_response(
                    200,
                    {"did": "did:plc:alice", "handle": "alice.test", "accessJwt": "acc-2", "refreshJwt": "ref-2"},
                ),
                f"w-{idx}",
            )
        return _sample_execution(op, _json_response(200, None), f"w-{idx}")

    exec_one = _ScriptedExecutor(handler)
    client = AtprotoClient("https://pds.example", executor=exec_one)
    dispatch = client.http_dispatcher()

    out1 = dispatch(
        goals.SiteCall(
            recipe_id="r",
            site_id="login",
            operation="com.atproto.server.createSession",
            effect="install-session",
            params=None,
            body={"identifier": "alice.test", "password": "pw"},
        )
    )
    assert out1.outcome_id == "success"
    assert client.session is not None and client.session.access_jwt == "acc-1"

    out2 = dispatch(
        goals.SiteCall(
            recipe_id="r",
            site_id="refresh",
            operation="com.atproto.server.refreshSession",
            effect="refresh-session",
            params=None,
            body=None,
        )
    )
    assert out2.outcome_id == "success"
    assert client.session is not None and client.session.access_jwt == "acc-2"

    out3 = dispatch(
        goals.SiteCall(
            recipe_id="r",
            site_id="logout",
            operation="com.atproto.server.deleteSession",
            effect="clear-session",
            params=None,
            body=None,
        )
    )
    assert out3.outcome_id == "success"
    assert client.session is None
    assert exec_one.requests[1][1] == "Bearer ref-1"
    assert exec_one.requests[2][1] == "Bearer ref-2"

    holder = SessionHolder(
        AccessSession(did="did:plc:alice", handle="alice.test", access_jwt="a1"),
        UnavailableRefresh(),
    )
    cas_ok = holder.compare_and_set(
        0,
        AccessSession(did="did:plc:alice", handle="alice.test", access_jwt="a2"),
        ConsumedRefresh(),
    )
    assert cas_ok == CasSuccess(revision=1)
    cas_stale = holder.compare_and_set(0, None, UnavailableRefresh())
    assert cas_stale == CasSuperseded(current_revision=1)


def test_successors() -> None:
    exec_one = _ScriptedExecutor(
        lambda op, _inst, _idx: _sample_execution(
            op,
            _json_response(
                200,
                {"did": "did:plc:alice", "handle": "alice.test", "accessJwt": "acc-next", "refreshJwt": "ref-next"},
            ),
            "s1",
        )
    )
    base = AtprotoClient("https://pds.example", executor=exec_one)
    bearer = base.with_bearer("did:plc:alice", "alice.test", "acc-bearer")
    assert isinstance(bearer.refresh_session_exchange(), NotSent)

    restored_no_ref = base.restore_session(
        RestoreSessionInput(did="did:plc:alice", handle="alice.test", access_jwt="acc-no-ref", refresh_token=None)
    )
    assert isinstance(restored_no_ref.refresh_session_exchange(), NotSent)

    restored_with_ref = base.restore_session(
        RestoreSessionInput(
            did="did:plc:alice",
            handle="alice.test",
            access_jwt="acc-restored",
            refresh_token="ref-restored",
        )
    )
    view = restored_with_ref.session
    assert view is not None
    assert view.did == "did:plc:alice"
    assert view.access_jwt == "acc-restored"
    assert not hasattr(view, "refresh_credential")
    assert set(type(view).__dataclass_fields__) == {"did", "handle", "access_jwt"}

    refreshed = restored_with_ref.refresh_session_exchange()
    assert isinstance(refreshed, Accepted)
    assert exec_one.requests[0][1] == "Bearer ref-restored"

    absent = restored_with_ref.without_session()
    assert absent.session is None
    assert restored_with_ref.session is not None
    assert restored_with_ref.session.access_jwt == "acc-next"
