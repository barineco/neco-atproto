import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import neco_atproto/client
import neco_atproto/goals
import neco_atproto/lexicon
import neco_atproto/wire
import necoherence/exact_json as json
import necoherence/semantic_types as types

pub type Peer

@external(erlang, "client_peer_ffi", "start")
fn peer_start(rounds: Int) -> #(Peer, Int)

@external(erlang, "client_peer_ffi", "stop")
fn peer_stop(peer: Peer) -> List(#(String, String, String))

pub fn thin_client_login_helpers_call_recipe_and_errors_test() {
  let assert Error(client.InvalidEndpoint(_)) = client.new("ftp://invalid")

  let #(peer, port) = peer_start(10)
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

  let assert Ok(profile) = client.get_profile(authed, "alice.test")
  let profile_payload =
    lexicon.value_appbskyactordefsprofileviewdetaileddefsprofileviewdetailed(
      lexicon.value_appbskyactorgetprofiledefsmainoutputschema(profile),
    )
  let assert types.Present("did:plc:alice") = profile_payload.did
  let assert types.Present("alice.test") = profile_payload.handle
  let assert types.Present("Alice") = profile_payload.displayname

  let assert Ok(timeline) = client.get_timeline(authed, Some(10), None)
  let timeline_payload =
    lexicon.value_appbskyfeedgettimelinedefsmainoutputschema(timeline)
  let assert types.Present([]) = timeline_payload.feed

  let assert Ok(post) =
    client.create_post(
      authed,
      "Hello AT Protocol!",
      Some("2026-12-04T00:00:00Z"),
    )
  let post_payload =
    lexicon.value_comatprotorepocreaterecorddefsmainoutputschema(post)
  let assert types.Present("at://did:plc:alice/app.bsky.feed.post/3k2post") =
    post_payload.uri
  let assert types.Present(
    "bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  ) = post_payload.cid

  let assert Ok(thread) =
    client.get_post_thread(
      authed,
      "at://did:plc:alice/app.bsky.feed.post/3k2post",
      Some(3),
    )
  let thread_payload =
    lexicon.value_appbskyfeedgetpostthreaddefsmainoutputschema(thread)
  let assert types.Present(
    lexicon.AppBskyFeedGetPostThreadDefsMainOutputSchemaPropertiesThreadAppBskyFeedDefsNotFoundPost(
      not_found_product,
    ),
  ) = thread_payload.thread
  let not_found = lexicon.preserved_product_value(not_found_product)
  let assert types.Present(True) = not_found.notfound
  let assert types.Present("at://did:plc:alice/app.bsky.feed.post/3k2post") =
    not_found.uri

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

  let assert Error(client.WireError(wire.ValueFailure(
    "app.bsky.actor.getProfile",
    "output",
    _,
  ))) = client.get_profile(authed, "invalid-profile.test")

  let observed = peer_stop(peer)
  let assert 10 = list.length(observed)
  let assert [r0, r1, r2, r3, _r4, _r5, r6, r7, _r8, _r9] = observed
  let assert "" = r0.1
  let assert "Bearer access-tok" = r1.1
  let assert "Bearer access-tok" = r2.1
  let assert True = string.contains(r2.0, "limit=10")
  let assert "Bearer access-tok" = r3.1
  let assert True = string.contains(r3.2, "Hello AT Protocol!")
  let assert "" = r6.1
  let assert "Bearer access-tok" = r7.1
}
