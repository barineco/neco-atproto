# SPDX-FileCopyrightText: 2026 barineco
# SPDX-License-Identifier: MIT

from __future__ import annotations

from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import threading
from typing import Any

from necoherence import network_effect as ne
from necoherence.request_progression import ExecutionHandle, RequestIdentity
import pytest

import neco_atproto
from neco_atproto import (
    Accepted,
    AtprotoClient,
    ClientError,
    ExchangeOperation,
    InvalidResponseSchema,
    NotSent,
    NotSentCause,
    RefreshCredential,
    Rejected,
    RestoreSessionInput,
    ServerErrorStatus,
    Session,
    TransportFailed,
    UnexpectedStatus,
    Unknown,
    exchange_delete_session,
    exchange_refresh_session,
)
from neco_atproto.network_binding import (
    CausalIdentity,
    OperationExecution,
    OperationExecutor,
)


def _sample_execution(
    outcome: ne.ResponseOutcome,
    handle: str | None,
) -> OperationExecution:
    attempt = ne.AttemptIdentity(
        RequestIdentity("com.atproto.server.refreshSession", "test@1", 0),
        0,
    )
    instruction = ne.HttpWireInstruction(
        "POST",
        "http://127.0.0.1:1/xrpc/com.atproto.server.refreshSession",
        (),
        b"",
    )
    exec_handle = ExecutionHandle(handle) if handle is not None else None
    return OperationExecution(
        state=ne.empty_network_state(),
        terminal=ne.NetworkTerminal(
            outcome=outcome,
            effect=ne.Unknown(ne.UnknownEffectReason.HOST_FAILURE),
        ),
        ledger_record_count=1,
        issued_command_count=1,
        causal_identity=CausalIdentity(
            attempt=attempt,
            instruction_digest="00",
            handle=exec_handle,
        ),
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


class _FakeExecutor(OperationExecutor):
    def __init__(
        self,
        handler: Callable[[str, ne.HttpWireInstruction], OperationExecution],
    ) -> None:
        self._handler = handler
        self.calls: list[tuple[str, ne.HttpWireInstruction]] = []

    @property
    def endpoint(self) -> str:
        return "http://127.0.0.1:1"

    def execute(self, operation_id: str, instruction: ne.HttpWireInstruction) -> OperationExecution:
        self.calls.append((operation_id, instruction))
        return self._handler(operation_id, instruction)


def _make_credential() -> RefreshCredential:
    from neco_atproto.refresh_exchange import _credential_from_response_token

    cred = _credential_from_response_token("refresh-tok")
    assert cred is not None
    return cred


class _ScriptedHttpServer:
    def __init__(
        self,
        responder: Callable[[str, str, dict[str, str]], tuple[int, dict[str, str], bytes]],
    ) -> None:
        self.requests: list[dict[str, Any]] = []
        requests = self.requests

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8") if length > 0 else ""
                req_headers = {k.lower(): v for k, v in self.headers.items()}
                requests.append(
                    {
                        "method": "POST",
                        "path": self.path,
                        "authorization": self.headers.get("Authorization"),
                        "body": raw,
                    }
                )
                status, headers, body = responder(self.path, raw, req_headers)
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        addr = self._httpd.server_address
        host = addr[0] if isinstance(addr[0], str) else addr[0].decode("ascii")
        port = addr[1]
        self.endpoint = f"http://{host}:{port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


def test_py_exchange_outcomes() -> None:
    cred = _make_credential()
    cfg = ne.HostConfiguration(1024, 1024)
    attempt = ne.AttemptIdentity(RequestIdentity("com.atproto.server.refreshSession", "t", 0), 0)

    missing_exec = _FakeExecutor(lambda _op, _inst: _sample_execution(_json_response(200, {}), "unused"))
    missing_res = exchange_refresh_session(None, missing_exec)
    assert isinstance(missing_res, NotSent)
    assert missing_res.failure.operation == ExchangeOperation.REFRESH_SESSION
    assert missing_res.failure.cause == NotSentCause.MISSING_CREDENTIAL
    assert len(missing_exec.calls) == 0

    start_failed_exec = _FakeExecutor(
        lambda _op, _inst: _sample_execution(
            ne.Failed(
                ne.NetworkHostFailure(
                    attempt=attempt,
                    stage=ne.HostStage.START,
                    configuration=cfg,
                    cause=ne.UnsupportedUriScheme(),
                )
            ),
            None,
        )
    )
    start_res = exchange_refresh_session(cred, start_failed_exec)
    assert isinstance(start_res, NotSent)
    assert start_res.failure.cause == NotSentCause.UNSUPPORTED_URI_SCHEME
    assert len(start_failed_exec.calls) == 1

    after_send_exec = _FakeExecutor(
        lambda _op, _inst: _sample_execution(
            ne.Failed(
                ne.NetworkHostFailure(
                    attempt=attempt,
                    stage=ne.HostStage.RESPONSE_HEADERS,
                    configuration=cfg,
                    cause=ne.ResponseHeadersFailed(),
                )
            ),
            "h1",
        )
    )
    after_res = exchange_refresh_session(cred, after_send_exec)
    assert isinstance(after_res, Unknown)
    assert isinstance(after_res.failure.cause, TransportFailed)
    assert len(after_send_exec.calls) == 1

    rejected_exec = _FakeExecutor(
        lambda _op, _inst: _sample_execution(
            _json_response(400, {"error": "ExpiredToken", "message": "expired"}),
            "h2",
        )
    )
    rejected_res = exchange_refresh_session(cred, rejected_exec)
    assert isinstance(rejected_res, Rejected)
    assert rejected_res.rejection.status == 400
    assert rejected_res.rejection.error is not None
    assert rejected_res.rejection.error.value == "ExpiredToken"
    assert len(rejected_exec.calls) == 1

    redirect_exec = _FakeExecutor(lambda _op, _inst: _sample_execution(_json_response(302, {}), "h3"))
    redirect_res = exchange_refresh_session(cred, redirect_exec)
    assert isinstance(redirect_res, Unknown)
    assert redirect_res.failure.cause == UnexpectedStatus(302)

    invalid_2xx_exec = _FakeExecutor(
        lambda _op, _inst: _sample_execution(_json_response(200, {"did": "did:plc:alice"}), "h4")
    )
    invalid_2xx_res = exchange_refresh_session(cred, invalid_2xx_exec)
    assert isinstance(invalid_2xx_res, Unknown)
    assert isinstance(invalid_2xx_res.failure.cause, InvalidResponseSchema)

    accepted_exec = _FakeExecutor(
        lambda _op, _inst: _sample_execution(
            _json_response(
                200,
                {
                    "did": "did:plc:alice",
                    "handle": "alice.test",
                    "accessJwt": "access-2",
                    "refreshJwt": "refresh-2",
                },
            ),
            "h5",
        )
    )
    accepted_res = exchange_refresh_session(cred, accepted_exec)
    assert isinstance(accepted_res, Accepted)
    assert accepted_res.value.did == "did:plc:alice"
    assert len(accepted_exec.calls) == 1

    del_non_empty = _FakeExecutor(lambda _op, _inst: _sample_execution(_json_response(200, {"x": 1}), "h6"))
    del_invalid = exchange_delete_session(cred, del_non_empty)
    assert isinstance(del_invalid, Unknown)
    assert isinstance(del_invalid.failure.cause, InvalidResponseSchema)

    del_ok = _FakeExecutor(lambda _op, _inst: _sample_execution(_json_response(200, None), "h7"))
    del_res = exchange_delete_session(cred, del_ok)
    assert isinstance(del_res, Accepted)
    assert del_res.value is None
    assert len(del_ok.calls) == 1


def test_py_connect_branch() -> None:
    cred = _make_credential()

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    closed_port = sock.getsockname()[1]
    sock.close()

    closed_client = AtprotoClient(f"http://127.0.0.1:{closed_port}")
    closed_res = exchange_refresh_session(cred, closed_client._get_executor())
    assert isinstance(closed_res, NotSent)
    assert closed_res.failure.cause == NotSentCause.CONNECTION_FAILED

    dns_client = AtprotoClient("http://nonexistent.invalid")
    dns_res = exchange_refresh_session(cred, dns_client._get_executor())
    assert isinstance(dns_res, NotSent)
    assert dns_res.failure.cause in (NotSentCause.NAME_RESOLUTION_FAILED, NotSentCause.CONNECTION_FAILED)

    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    drop_port = listener.getsockname()[1]
    accepted_requests = [0]

    def drop_server() -> None:
        conn, _ = listener.accept()
        _ = conn.recv(4096)
        accepted_requests[0] += 1
        conn.close()
        listener.close()

    thread = threading.Thread(target=drop_server, daemon=True)
    thread.start()
    drop_client = AtprotoClient(f"http://127.0.0.1:{drop_port}")
    drop_res = exchange_refresh_session(cred, drop_client._get_executor())
    thread.join(timeout=3)
    assert accepted_requests[0] == 1
    assert isinstance(drop_res, Unknown)
    assert isinstance(drop_res.failure.cause, TransportFailed)


def test_generic_delete_refresh_credential_and_missing_credential() -> None:
    def responder(path: str, _raw: str, _headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        if path == "/xrpc/com.atproto.server.createSession":
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "did": "did:plc:alice",
                        "handle": "alice.test",
                        "accessJwt": "access-tok",
                        "refreshJwt": "refresh-tok",
                    }
                ).encode("utf-8"),
            )
        if path == "/xrpc/com.atproto.server.deleteSession":
            return (200, {}, b"")
        return (404, {"Content-Type": "application/json"}, b"{}")

    server = _ScriptedHttpServer(responder)
    try:
        base = AtprotoClient(server.endpoint)
        authed, _ = base.login("alice.test", "app-password")

        with pytest.raises(ClientError) as call_del_err:
            authed.call("com.atproto.server.deleteSession")
        assert call_del_err.value.kind == "refresh_via_recipe_only"
        with pytest.raises(ClientError) as call_ref_err:
            authed.call("com.atproto.server.refreshSession")
        assert call_ref_err.value.kind == "refresh_via_recipe_only"
        assert len(server.requests) == 1

        exchange_out = authed.delete_session_exchange()
        assert isinstance(exchange_out, Accepted)
        assert authed.session is None
        assert len(server.requests) == 2
        assert server.requests[1]["path"] == "/xrpc/com.atproto.server.deleteSession"
        assert server.requests[1]["authorization"] == "Bearer refresh-tok"

        access_only = base.without_session().with_bearer("did:plc:alice", "alice.test", "access-tok")
        with pytest.raises(ClientError) as err1:
            access_only.call("com.atproto.server.deleteSession")
        assert err1.value.kind == "refresh_via_recipe_only"

        with pytest.raises(ClientError) as err2:
            access_only.call("com.atproto.server.refreshSession")
        assert err2.value.kind == "refresh_via_recipe_only"

        anon = base.without_session()
        with pytest.raises(ClientError) as err3:
            anon.call("com.atproto.server.deleteSession")
        assert err3.value.kind == "refresh_via_recipe_only"

        with pytest.raises(ClientError) as err4:
            anon.call("com.atproto.server.refreshSession")
        assert err4.value.kind == "refresh_via_recipe_only"

        del_missing = access_only.delete_session_exchange()
        assert isinstance(del_missing, NotSent)
        assert del_missing.failure.cause == NotSentCause.MISSING_CREDENTIAL

        ref_missing = access_only.refresh_session_exchange()
        assert isinstance(ref_missing, NotSent)
        assert ref_missing.failure.cause == NotSentCause.MISSING_CREDENTIAL

        assert len(server.requests) == 2
    finally:
        server.close()


def test_py_no_transport_resend_and_server_5xx() -> None:
    def responder_503(path: str, _raw: str, _headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        if path == "/xrpc/com.atproto.server.createSession":
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "did": "did:plc:alice",
                        "handle": "alice.test",
                        "accessJwt": "access-tok",
                        "refreshJwt": "refresh-tok",
                    }
                ).encode("utf-8"),
            )
        return (503, {"Retry-After": "0", "Content-Type": "application/json"}, b'{"error":"Unavailable"}')

    server_503 = _ScriptedHttpServer(responder_503)
    try:
        authed, _ = AtprotoClient(server_503.endpoint).login("a", "b")
        before = len(server_503.requests)
        res_503 = authed.refresh_session_exchange()
        assert isinstance(res_503, Unknown)
        assert res_503.failure.cause == ServerErrorStatus(503)
        assert len(server_503.requests) - before == 1
    finally:
        server_503.close()

    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    port = listener.getsockname()[1]
    refresh_count = [0]

    def raw_serve() -> None:
        for _ in range(2):
            conn, _ = listener.accept()
            data = conn.recv(4096)
            if b"com.atproto.server.createSession" in data:
                body = json.dumps(
                    {
                        "did": "did:plc:alice",
                        "handle": "alice.test",
                        "accessJwt": "access-tok",
                        "refreshJwt": "refresh-tok",
                    }
                ).encode("utf-8")
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                    + str(len(body)).encode("ascii")
                    + b"\r\nConnection: keep-alive\r\n\r\n"
                    + body
                )
                conn.close()
            else:
                refresh_count[0] += 1
                conn.close()
        listener.close()

    thread = threading.Thread(target=raw_serve, daemon=True)
    thread.start()
    authed, _ = AtprotoClient(f"http://127.0.0.1:{port}").login("a", "b")
    drop_res = authed.refresh_session_exchange()
    thread.join(timeout=3)
    assert isinstance(drop_res, Unknown)
    assert refresh_count[0] == 1

    for status in (500, 502):
        def make_responder(code: int) -> Callable[[str, str, dict[str, str]], tuple[int, dict[str, str], bytes]]:
            def _resp(path: str, _raw: str, _headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
                if path == "/xrpc/com.atproto.server.createSession":
                    return (
                        200,
                        {"Content-Type": "application/json"},
                        json.dumps(
                            {
                                "did": "did:plc:alice",
                                "handle": "alice.test",
                                "accessJwt": "access-tok",
                                "refreshJwt": "refresh-tok",
                            }
                        ).encode("utf-8"),
                    )
                return (code, {"Content-Type": "application/json"}, b'{"error":"ServerError"}')

            return _resp

        server_5xx = _ScriptedHttpServer(make_responder(status))
        try:
            authed, _ = AtprotoClient(server_5xx.endpoint).login("a", "b")
            before = len(server_5xx.requests)
            res = authed.refresh_session_exchange()
            assert isinstance(res, Unknown)
            assert res.failure.cause == ServerErrorStatus(status)
            assert len(server_5xx.requests) - before == 1
        finally:
            server_5xx.close()


def test_sdk_refresh_string_unexposed() -> None:
    assert "refresh_jwt" not in Session.__dataclass_fields__
    assert not hasattr(neco_atproto, "_credential_from_response_token")
    assert not hasattr(neco_atproto, "_build_refresh_auth")

    pkg_dir = Path(__file__).resolve().parent.parent / "src" / "neco_atproto"
    external_token_refs: list[str] = []
    for path in sorted(pkg_dir.glob("*.py")):
        if path.name == "refresh_exchange.py":
            continue
        if "._token" in path.read_text(encoding="utf-8"):
            external_token_refs.append(path.name)
    assert external_token_refs == []

    def responder(path: str, _raw: str, _headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        if path == "/xrpc/com.atproto.server.createSession":
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "did": "did:plc:alice",
                        "handle": "alice.test",
                        "accessJwt": "access-secret-1",
                        "refreshJwt": "refresh-secret-1",
                    }
                ).encode("utf-8"),
            )
        if path == "/xrpc/com.atproto.server.refreshSession":
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "did": "did:plc:alice",
                        "handle": "alice.test",
                        "accessJwt": "access-secret-2",
                        "refreshJwt": "refresh-secret-2",
                    }
                ).encode("utf-8"),
            )
        return (404, {"Content-Type": "application/json"}, b"{}")

    server = _ScriptedHttpServer(responder)
    try:
        base = AtprotoClient(server.endpoint)
        authed, session = base.login("alice.test", "app-password")
        assert not hasattr(session, "refresh_jwt")
        assert not hasattr(session, "refresh_credential")
        assert "refresh_credential" not in Session.__dataclass_fields__
        assert "refresh-secret-1" not in repr(session)
        assert "refresh-secret-1" not in str(session)
        assert "access-secret-1" not in repr(session)

        restored = base.without_session().restore_session(
            RestoreSessionInput(
                did=session.did,
                handle=session.handle,
                access_jwt=session.access_jwt,
                refresh_token="refresh-secret-1",
            )
        )
        assert restored.session is not None
        assert not hasattr(restored.session, "refresh_credential")
        assert "refresh-secret-1" not in repr(restored.session)
        assert "refresh-secret-1" not in str(restored.session)

        refreshed = authed.refresh_session_exchange()
        assert isinstance(refreshed, Accepted)
        next_client, next_session = refreshed.value
        assert not hasattr(next_session, "refresh_jwt")
        assert not hasattr(next_session, "refresh_credential")
        assert "refresh-secret-2" not in repr(next_session)
        assert "refresh-secret-2" not in str(next_session)
        assert "access-secret-2" not in repr(next_session)

        with pytest.raises(ClientError) as generic_err:
            next_client.call("com.atproto.server.refreshSession")
        assert generic_err.value.kind == "refresh_via_recipe_only"
    finally:
        server.close()
