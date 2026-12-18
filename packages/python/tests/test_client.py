from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import inspect
import json
import threading
from typing import Any, get_type_hints

from necoherence import network_effect as ne
from necoherence.request_progression import ExecutionHandle, RequestIdentity
from necoherence.signature_values import JsonFailure, ValueFailure
import pytest

from neco_atproto import AtprotoClient, ClientError, goals, wire
import neco_atproto.client as client_module
from neco_atproto.network_binding import CausalIdentity, OperationExecution


class _MockServer:
    def __init__(self) -> None:
        self.observed: list[dict[str, Any]] = []
        observed = self.observed

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8") if length > 0 else ""
                observed.append(
                    {
                        "method": method,
                        "path": self.path,
                        "authorization": self.headers.get("Authorization"),
                        "body": raw,
                    }
                )
                if self.path == "/xrpc/com.atproto.server.createSession":
                    if "bad-password" in raw:
                        self._send(400, {"error": "AccountTakedown", "message": "taken down"})
                    else:
                        self._send(
                            200,
                            {
                                "did": "did:plc:alice",
                                "handle": "alice.test",
                                "accessJwt": "access-tok",
                                "refreshJwt": "refresh-tok",
                            },
                        )
                elif self.path.startswith("/xrpc/app.bsky.actor.getProfile?"):
                    if "actor=invalid-profile.test" in self.path:
                        self._send(200, {"handle": "alice.test"})
                    else:
                        self._send(200, {"did": "did:plc:alice", "handle": "alice.test", "displayName": "Alice"})
                elif self.path.startswith("/xrpc/app.bsky.feed.getTimeline"):
                    self._send(200, {"feed": []})
                elif self.path == "/xrpc/com.atproto.repo.createRecord":
                    self._send(
                        200,
                        {
                            "uri": "at://did:plc:alice/app.bsky.feed.post/3k2post",
                            "cid": "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        },
                    )
                elif self.path.startswith("/xrpc/app.bsky.feed.getPostThread?"):
                    self._send(
                        200,
                        {
                            "thread": {
                                "$type": "app.bsky.feed.defs#notFoundPost",
                                "uri": "at://did:plc:alice/app.bsky.feed.post/3k2post",
                                "notFound": True,
                            }
                        },
                    )
                elif self.path.startswith("/xrpc/com.atproto.identity.resolveHandle?"):
                    self._send(200, {"did": "did:plc:alice"})
                else:
                    self._send(404, {"error": "NotFound", "message": "unknown"})

            def _send(self, status: int, payload: dict[str, Any]) -> None:
                data = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        host, port = self._httpd.server_address
        self.endpoint = f"http://{host}:{port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


def test_thin_client_login_helpers_call_recipe_and_errors_over_loopback_http() -> None:
    with pytest.raises(ClientError) as invalid_ep:
        AtprotoClient("ftp://invalid")
    assert invalid_ep.value.kind == "invalid_endpoint"

    server = _MockServer()
    try:
        client = AtprotoClient(server.endpoint)
        assert client.session is None

        with pytest.raises(ClientError) as missing:
            client.create_post("blocked")
        assert missing.value.kind == "missing_session"
        assert len(server.observed) == 0

        authed, session = client.login("alice.test", "app-password")
        assert authed is client
        assert session.did == "did:plc:alice"
        assert session.handle == "alice.test"
        assert authed.session == session
        assert not hasattr(session, "refresh_credential")
        assert "access-tok" not in repr(session)
        from neco_atproto.network_binding import DirectAuth
        assert "access-tok" not in repr(DirectAuth.bearer("access-tok"))

        profile = authed.get_profile("alice.test")
        assert profile.did == "did:plc:alice"
        assert profile.handle == "alice.test"
        assert profile.displayName == "Alice"

        timeline = authed.get_timeline(limit=10)
        assert timeline.feed == []

        post = authed.create_post("Hello AT Protocol!", created_at="2026-12-04T00:00:00Z")
        assert post.uri == "at://did:plc:alice/app.bsky.feed.post/3k2post"
        assert post.cid == "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

        thread = authed.get_post_thread("at://did:plc:alice/app.bsky.feed.post/3k2post", depth=3)
        assert thread.thread.branch == "app.bsky.feed.defs#notFoundPost"
        assert thread.thread.value.notFound is True
        assert thread.thread.value.uri == "at://did:plc:alice/app.bsky.feed.post/3k2post"

        anon = client.without_session()
        resolved = anon.call("com.atproto.identity.resolveHandle", params={"handle": "alice.test"})
        assert resolved == {"did": "did:plc:alice"}

        recipe = anon.run_recipe(
            "profile.current.with-login",
            {"login.input": {"identifier": "alice.test", "password": "app-password"}},
        )
        assert isinstance(recipe, goals.GoalSuccess)
        assert recipe.value["handle"] == "alice.test"
        assert anon.session is not None
        assert anon.session.did == "did:plc:alice"

        with pytest.raises(ClientError) as xrpc_err:
            anon.login("alice.test", "bad-password")
        assert xrpc_err.value.kind == "xrpc_error"
        assert isinstance(xrpc_err.value.detail, wire.DeclaredErrorResult)
        assert xrpc_err.value.detail.error == "AccountTakedown"
        assert anon.session is not None
        assert anon.session.did == "did:plc:alice"

        assert server.observed[0]["authorization"] is None
        assert server.observed[1]["authorization"] == "Bearer access-tok"
        assert server.observed[2]["authorization"] == "Bearer access-tok"
        assert "limit=10" in server.observed[2]["path"]
        assert server.observed[3]["authorization"] == "Bearer access-tok"
        assert "Hello AT Protocol!" in server.observed[3]["body"]
        assert server.observed[6]["authorization"] is None
        assert server.observed[7]["authorization"] == "Bearer access-tok"

        with pytest.raises(ClientError) as invalid_shape:
            authed.get_profile("invalid-profile.test")
        assert invalid_shape.value.kind == "response_shape"
        assert isinstance(invalid_shape.value.detail, wire.ResponseShape)
        assert invalid_shape.value.detail.kind == "schema"
        assert invalid_shape.value.detail.operation == "app.bsky.actor.getProfile"
    finally:
        server.close()


def test_typed_client_return_annotations_and_public_surface() -> None:
    expected_annotations = {
        AtprotoClient.get_profile: "GetProfileOutput",
        AtprotoClient.get_timeline: "GetTimelineOutput",
        AtprotoClient.create_post: "CreatePostOutput",
        AtprotoClient.get_post_thread: "GetPostThreadOutput",
    }
    for method, expected_return in expected_annotations.items():
        hints = get_type_hints(method)
        assert "return" in hints
        assert inspect.signature(method).return_annotation == expected_return

    expected_public = {
        "CLIENT_SESSION_FAILURE_KINDS",
        "AtprotoClient",
        "ClientError",
        "ClientSessionFailureKind",
        "RestoreSessionInput",
        "Session",
    }
    assert set(client_module.__all__) == expected_public
    assert "ValueFailure" not in vars(client_module)


def test_ri_1_to_ri_12_invariants_across_unified_response_decoding(monkeypatch: pytest.MonkeyPatch) -> None:
    next_response: dict[str, Any] = {
        "status": 200,
        "content_type": "application/json",
        "body": b"{}",
    }

    class ScriptedExecutor:
        @property
        def endpoint(self) -> str:
            return "https://pds.example"

        def execute(self, operation_id: str, instruction: ne.HttpWireInstruction) -> OperationExecution:
            ct = next_response["content_type"]
            headers = () if ct is None else (ne.RawHeaderField("content-type", ct.encode("utf-8")),)
            outcome = ne.Response(
                ne.RawHttpResponse(next_response["status"], headers, next_response["body"]),
                provenance=ne.HeaderProvenance.LIBRARY_NORMALIZED,
            )
            attempt = ne.AttemptIdentity(ne.RequestIdentity(operation_id, "ri-test@1", 0), 0)
            return OperationExecution(
                ne.empty_network_state(),
                ne.NetworkTerminal(outcome, ne.Unknown(ne.UnknownEffectReason.HOST_FAILURE)),
                1,
                1,
                CausalIdentity(attempt, "00", ExecutionHandle("h")),
            )

    client = AtprotoClient("https://pds.example", executor=ScriptedExecutor()).with_bearer(
        "did:plc:alice", "alice.test", "access-tok"
    )

    def invoke(op: str) -> object:
        if op == "get_profile":
            return client.get_profile("alice.test")
        if op == "get_timeline":
            return client.get_timeline()
        if op == "create_post":
            return client.create_post("hello", created_at="2026-12-04T00:00:00Z")
        return client.get_post_thread("at://did:plc:alice/app.bsky.feed.post/3k2post")

    op_nsids = {
        "get_profile": "app.bsky.actor.getProfile",
        "get_timeline": "app.bsky.feed.getTimeline",
        "create_post": "com.atproto.repo.createRecord",
        "get_post_thread": "app.bsky.feed.getPostThread",
    }

    for op_name, nsid in op_nsids.items():
        next_response = {"status": 200, "content_type": "application/json", "body": b"{}"}
        with pytest.raises(ClientError) as err:
            invoke(op_name)
        assert err.value.kind == "response_shape"
        assert isinstance(err.value.detail, wire.ResponseShape)
        assert err.value.detail.kind == "schema"
        assert err.value.detail.operation == nsid
        assert isinstance(err.value.detail.source, ValueFailure)

        for bad_body in (b"{bad", b""):
            next_response = {"status": 200, "content_type": "application/json", "body": bad_body}
            with pytest.raises(ClientError) as err:
                invoke(op_name)
            assert err.value.kind == "response_shape"
            assert isinstance(err.value.detail, wire.ResponseShape)
            assert err.value.detail.kind == "syntax"
            assert err.value.detail.operation == nsid
            assert isinstance(err.value.detail.source, JsonFailure)

        next_response = {"status": 200, "content_type": "application/json", "body": b"\xff\xfe"}
        with pytest.raises(ClientError) as err:
            invoke(op_name)
        assert err.value.kind == "response_shape"
        assert isinstance(err.value.detail, wire.ResponseShape)
        assert err.value.detail.kind == "utf8"
        assert err.value.detail.operation == nsid
        assert isinstance(err.value.detail.source, UnicodeDecodeError)

        for bad_ct in ("text/html", "application/json; charset=latin1"):
            next_response = {"status": 200, "content_type": bad_ct, "body": b"{}"}
            with pytest.raises(ClientError) as err:
                invoke(op_name)
            assert err.value.kind == "response_shape"
            assert isinstance(err.value.detail, wire.ResponseShape)
            assert err.value.detail.kind == "content_type"
            assert err.value.detail.operation == nsid

        next_response = {"status": 200, "content_type": "application/json", "body": b'{"k":1,"k":2}'}
        with pytest.raises(ClientError) as err:
            invoke(op_name)
        assert err.value.kind == "response_shape"
        assert isinstance(err.value.detail, wire.ResponseShape)
        assert err.value.detail.kind == "syntax"
        assert err.value.detail.operation == nsid

    profile_bytes = b'{"did":"did:plc:alice","handle":"alice.test","followersCount":9007199254740993}'
    next_response = {"status": 200, "content_type": "Application/JSON; Charset=UTF-8", "body": profile_bytes}
    typed_profile = client.get_profile("alice.test")
    assert typed_profile.followersCount == 9007199254740993

    generic_profile = client.call("app.bsky.actor.getProfile", params={"actor": "alice.test"})
    assert generic_profile == {"did": "did:plc:alice", "handle": "alice.test", "followersCount": 9007199254740993}

    op_val = wire.operation_value("app.bsky.actor.getProfile")
    assert isinstance(op_val, wire.OperationValue)
    wire_profile = wire.decode_output(op_val, "Application/JSON; Charset=UTF-8", profile_bytes)
    assert isinstance(wire_profile, wire.DecodedOutput)
    assert wire_profile.value == typed_profile
    assert wire_profile.json_value == generic_profile

    recipe_out = client.run_recipe("profile.current.with-session", {"selected-did": "did:plc:alice"})
    assert isinstance(recipe_out, goals.GoalSuccess)
    assert recipe_out.value == generic_profile

    post_payload = {
        "uri": "at://did:plc:alice/app.bsky.feed.post/3k2post",
        "cid": "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "author": {"did": "did:plc:alice", "handle": "alice.test"},
        "record": {"$type": "app.bsky.feed.post", "text": "hi", "createdAt": "2026-12-04T00:00:00Z"},
        "indexedAt": "2026-12-04T00:00:00Z",
        "likeCount": 9007199254740993,
    }
    next_response = {
        "status": 200,
        "content_type": "application/json; charset=utf-8",
        "body": json.dumps({"feed": [{"post": post_payload}]}).encode("utf-8"),
    }
    timeline_out = client.get_timeline()
    assert timeline_out.feed[0].post.likeCount == 9007199254740993

    next_response = {
        "status": 200,
        "content_type": "application/json; charset=utf-8",
        "body": json.dumps({"thread": {"$type": "app.bsky.feed.defs#threadViewPost", "post": post_payload}}).encode("utf-8"),
    }
    thread_out = client.get_post_thread("at://did:plc:alice/app.bsky.feed.post/3k2post")
    assert thread_out.thread.branch == "app.bsky.feed.defs#threadViewPost"
    assert thread_out.thread.value.post.likeCount == 9007199254740993

    class CustomTransportDefect(Exception):
        pass

    sentinel = CustomTransportDefect("non-enumerated failure")
    with monkeypatch.context() as mp:
        mp.setattr(wire, "decode_wire_json", lambda _text: (_ for _ in ()).throw(sentinel))
        next_response = {"status": 200, "content_type": "application/json", "body": profile_bytes}
        with pytest.raises(CustomTransportDefect) as raised:
            client.get_profile("alice.test")
        assert raised.value is sentinel

    next_response = {"status": 400, "content_type": "application/json", "body": b'{"error":"NotFound","message":"missing"}'}
    with pytest.raises(ClientError) as err:
        client.get_post_thread("at://did:plc:alice/app.bsky.feed.post/3k2post")
    assert err.value.kind == "xrpc_error"
    assert isinstance(err.value.detail, wire.DeclaredErrorResult)
    assert err.value.detail.error == "NotFound"

    next_response = {"status": 503, "content_type": "application/json", "body": b'{"error":"FutureError","message":"bad"}'}
    with pytest.raises(ClientError) as err:
        client.get_profile("alice.test")
    assert err.value.kind == "xrpc_error"
    assert isinstance(err.value.detail, wire.UnknownErrorResult)
    assert err.value.detail.error == "FutureError"

    next_response = {"status": 200, "content_type": "application/json", "body": b"{}"}
    with pytest.raises(ClientError) as err:
        client.call("app.bsky.actor.putPreferences", body={"preferences": []})
    assert err.value.kind == "response_shape"
    assert isinstance(err.value.detail, wire.ResponseShape)
    assert err.value.detail.kind == "schema"
    assert err.value.detail.operation == "app.bsky.actor.putPreferences"

    next_response = {"status": 200, "content_type": None, "body": b""}
    assert client.call("app.bsky.actor.putPreferences", body={"preferences": []}) is None

    car_bytes = b"\x01\x02\xff"
    next_response = {"status": 200, "content_type": "text/plain", "body": car_bytes}
    with pytest.raises(ClientError) as err:
        client.call("com.atproto.sync.getRepo", params={"did": "did:plc:alice"})
    assert err.value.kind == "response_shape"
    assert isinstance(err.value.detail, wire.ResponseShape)
    assert err.value.detail.kind == "content_type"
    assert err.value.detail.operation == "com.atproto.sync.getRepo"

    next_response = {"status": 200, "content_type": "application/vnd.ipld.car", "body": car_bytes}
    assert client.call("com.atproto.sync.getRepo", params={"did": "did:plc:alice"}) == car_bytes

    session_before = client.session
    next_response = {
        "status": 200,
        "content_type": "text/html",
        "body": json.dumps({"did": "did:plc:bob", "handle": "bob.test", "accessJwt": "a", "refreshJwt": "r"}).encode("utf-8"),
    }
    with pytest.raises(ClientError) as err:
        client.login("bob.test", "pw")
    assert err.value.kind == "response_shape"
    assert isinstance(err.value.detail, wire.ResponseShape)
    assert err.value.detail.kind == "content_type"
    assert err.value.detail.operation == "com.atproto.server.createSession"
    assert client.session == session_before

    next_response = {
        "status": 200,
        "content_type": "application/json",
        "body": json.dumps({"preferences": [{"$type": "app.bsky.actor.defs#adultContentPref"}]}).encode("utf-8"),
    }
    with pytest.raises(ClientError) as err:
        client.call("app.bsky.actor.getPreferences", params={})
    assert err.value.kind == "response_shape"
    assert isinstance(err.value.detail, wire.ResponseShape)
    assert err.value.detail.kind == "schema"
    assert err.value.detail.path == "/preferences/0/enabled"

    next_response = {
        "status": 200,
        "content_type": "application/json",
        "body": json.dumps({"preferences": [{"$type": "app.bsky.actor.defs#bskyAppStatePref", "nuxs": [{"id": "nux-1"}]}]}).encode("utf-8"),
    }
    with pytest.raises(ClientError) as err:
        client.call("app.bsky.actor.getPreferences", params={})
    assert err.value.kind == "response_shape"
    assert isinstance(err.value.detail, wire.ResponseShape)
    assert err.value.detail.kind == "schema"
    assert err.value.detail.path == "/preferences/0/nuxs/0/completed"

    next_response = {
        "status": 200,
        "content_type": "application/json",
        "body": json.dumps({
            "preferences": [
                {"$type": "app.bsky.actor.defs#feedViewPref", "feed": "home"},
                {"$type": "app.bsky.actor.defs#mutedWordsPref", "items": [{"targets": ["content"], "value": "spam"}]},
                {"$type": "app.bsky.actor.defs#verificationPrefs"},
                {"$type": "app.bsky.actor.defs#liveEventPreferences"},
            ]
        }).encode("utf-8"),
    }
    prefs = client.call("app.bsky.actor.getPreferences", params={})
    assert "hideRepliesByUnfollowed" not in prefs["preferences"][0]
    assert "actorTarget" not in prefs["preferences"][1]["items"][0]
    assert "hideBadges" not in prefs["preferences"][2]
    assert "hideAllFeeds" not in prefs["preferences"][3]
