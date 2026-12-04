from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
from typing import Any

import pytest

from neco_atproto import AtprotoClient, ClientError, goals, wire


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
        assert client.session is None
        assert session.did == "did:plc:alice"
        assert session.handle == "alice.test"
        assert authed.session == session
        assert "access-tok" not in repr(session)
        from neco_atproto.network_binding import DirectAuth
        assert "access-tok" not in repr(DirectAuth.bearer("access-tok"))

        profile = authed.get_profile("alice.test")
        assert profile["displayName"] == "Alice"

        timeline = authed.get_timeline(limit=10)
        assert timeline == {"feed": []}

        post = authed.create_post("Hello AT Protocol!", created_at="2026-12-04T00:00:00Z")
        assert post["uri"] == "at://did:plc:alice/app.bsky.feed.post/3k2post"

        thread = authed.get_post_thread("at://did:plc:alice/app.bsky.feed.post/3k2post", depth=3)
        assert thread["thread"]["notFound"] is True

        resolved = client.call("com.atproto.identity.resolveHandle", params={"handle": "alice.test"})
        assert resolved == {"did": "did:plc:alice"}

        recipe = client.run_recipe(
            "profile.current.with-login",
            {"login.input": {"identifier": "alice.test", "password": "app-password"}},
        )
        assert isinstance(recipe, goals.GoalSuccess)
        assert recipe.value["handle"] == "alice.test"

        with pytest.raises(ClientError) as xrpc_err:
            client.login("alice.test", "bad-password")
        assert xrpc_err.value.kind == "xrpc_error"
        assert isinstance(xrpc_err.value.detail, wire.DeclaredErrorResult)
        assert xrpc_err.value.detail.error == "AccountTakedown"

        assert server.observed[0]["authorization"] is None
        assert server.observed[1]["authorization"] == "Bearer access-tok"
        assert server.observed[2]["authorization"] == "Bearer access-tok"
        assert "limit=10" in server.observed[2]["path"]
        assert server.observed[3]["authorization"] == "Bearer access-tok"
        assert "Hello AT Protocol!" in server.observed[3]["body"]
        assert server.observed[6]["authorization"] is None
        assert server.observed[7]["authorization"] == "Bearer access-tok"
    finally:
        server.close()
