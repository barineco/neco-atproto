import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import neco_atproto/client
import neco_atproto/goals
import neco_atproto/wire
import necoherence/exact_json as json

pub type Peer

@external(erlang, "client_peer_ffi", "start")
fn peer_start(rounds: Int) -> #(Peer, Int)

@external(erlang, "client_peer_ffi", "stop")
fn peer_stop(peer: Peer) -> List(#(String, String, String))

pub fn thin_client_login_helpers_call_recipe_and_errors_test() {
  let assert Error(client.InvalidEndpoint(_)) = client.new("ftp://invalid")

  let #(peer, port) = peer_start(9)
  let endpoint = "http://127.0.0.1:" <> int.to_string(port)
  let assert Ok(c) = client.new(endpoint)
  let assert None = client.session(c)

  let assert Error(client.MissingSession(_)) =
    client.create_post(c, "blocked", None)

  let assert Ok(#(authed, session)) =
    client.login(c, "alice.test", "app-password")
  let assert None = client.session(c)
  let assert "did:plc:alice" = session.did
  let assert "alice.test" = session.handle
  let assert Some(_) = client.session(authed)

  let assert Ok(json.JsonValueObj(profile)) =
    client.get_profile(authed, "alice.test")
  let assert Ok(json.JsonValueStr("Alice")) =
    list.key_find(profile, "displayName")

  let assert Ok(json.JsonValueObj(timeline)) =
    client.get_timeline(authed, Some(10), None)
  let assert Ok(json.JsonValueArr([])) = list.key_find(timeline, "feed")

  let assert Ok(json.JsonValueObj(post)) =
    client.create_post(
      authed,
      "Hello AT Protocol!",
      Some("2026-12-04T00:00:00Z"),
    )
  let assert Ok(json.JsonValueStr(
    "at://did:plc:alice/app.bsky.feed.post/3k2post",
  )) = list.key_find(post, "uri")

  let assert Ok(json.JsonValueObj(thread)) =
    client.get_post_thread(
      authed,
      "at://did:plc:alice/app.bsky.feed.post/3k2post",
      Some(3),
    )
  let assert Ok(json.JsonValueObj(inner_thread)) =
    list.key_find(thread, "thread")
  let assert Ok(json.JsonValueBool(True)) =
    list.key_find(inner_thread, "notFound")

  let assert Ok(Some(json.JsonValueObj(resolved))) =
    client.call(
      c,
      "com.atproto.identity.resolveHandle",
      Some(json.JsonValueObj([#("handle", json.JsonValueStr("alice.test"))])),
      None,
    )
  let assert Ok(json.JsonValueStr("did:plc:alice")) =
    list.key_find(resolved, "did")

  let recipe =
    client.run_recipe(c, "profile.current.with-login", [
      #(
        "login.input",
        json.JsonValueObj([
          #("identifier", json.JsonValueStr("alice.test")),
          #("password", json.JsonValueStr("app-password")),
        ]),
      ),
    ])
  let assert goals.GoalSuccess(Some(json.JsonValueObj(recipe_out)), _) = recipe
  let assert Ok(json.JsonValueStr("alice.test")) =
    list.key_find(recipe_out, "handle")

  let assert Error(client.XrpcError(
    400,
    wire.DeclaredError(_, "AccountTakedown", Some("taken down")),
  )) = client.login(c, "alice.test", "bad-password")

  let observed = peer_stop(peer)
  let assert 9 = list.length(observed)
  let assert [r0, r1, r2, r3, _r4, _r5, r6, r7, _r8] = observed
  let assert "" = r0.1
  let assert "Bearer access-tok" = r1.1
  let assert "Bearer access-tok" = r2.1
  let assert True = string.contains(r2.0, "limit=10")
  let assert "Bearer access-tok" = r3.1
  let assert True = string.contains(r3.2, "Hello AT Protocol!")
  let assert "" = r6.1
  let assert "Bearer access-tok" = r7.1
}
