import gleam/bit_array
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/string
import neco_atproto/client
import neco_atproto/goals
import neco_atproto/lexicon
import neco_atproto/wire
import necoherence/exact_json as json
import necoherence/semantic_generation_runtime as runtime
import necoherence/semantic_types as types
import necoherence/semantic_validation as validation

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
  let assert Ok(None) = client.session(c)

  let assert Error(client.MissingSession(_)) =
    client.create_post(c, "blocked", None)

  let assert Ok(session) = client.login(c, "alice.test", "app-password")
  let authed = c
  let assert "did:plc:alice" = session.did
  let assert "alice.test" = session.handle
  let assert None = session.refresh_credential
  let assert Ok(Some(held_session)) = client.session(authed)
  let assert True = held_session == session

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
  let assert types.Present(lexicon.AppBskyFeedGetPostThreadDefsMainOutputSchemaPropertiesThreadAppBskyFeedDefsNotFoundPost(
    not_found_product,
  )) = thread_payload.thread
  let not_found = lexicon.preserved_product_value(not_found_product)
  let assert types.Present(True) = not_found.notfound
  let assert types.Present("at://did:plc:alice/app.bsky.feed.post/3k2post") =
    not_found.uri

  let anon = client.without_session(c)
  let assert Ok(Some(json.JsonValueObj(resolved))) =
    client.call(
      anon,
      "com.atproto.identity.resolveHandle",
      Some(json.JsonValueObj([#("handle", json.JsonValueStr("alice.test"))])),
      None,
    )
  let assert Ok(json.JsonValueStr("did:plc:alice")) =
    list.key_find(resolved, "did")

  let recipe_client = client.without_session(c)
  let recipe =
    client.run_recipe(recipe_client, "profile.current.with-login", [
      #(
        "login.input",
        json.JsonValueObj([
          #("identifier", json.JsonValueStr("alice.test")),
          #("password", json.JsonValueStr("app-password")),
        ]),
      ),
    ])
  let assert Ok(goals.GoalSuccess(Some(json.JsonValueObj(recipe_out)), _)) =
    recipe
  let assert Ok(json.JsonValueStr("alice.test")) =
    list.key_find(recipe_out, "handle")

  let assert Error(client.XrpcError(
    400,
    wire.DeclaredError(_, "AccountTakedown", Some("taken down")),
  )) = client.login(client.without_session(c), "alice.test", "bad-password")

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

pub fn response_invariants_typed_and_generic_call_test() {
  let #(peer, port) = peer_start(36)
  let endpoint = "http://127.0.0.1:" <> int.to_string(port)
  let assert Ok(base) = client.new(endpoint)
  let authed = client.with_bearer(base, "did:plc:alice", "alice.test", "tok")

  // get_profile: RI-1..RI-5
  let assert Error(client.WireError(
    wire.ValueFailure(
      "app.bsky.actor.getProfile",
      "output",
      runtime.Constraint(validation.Rejected(profile_missing)),
    ) as profile_schema_err,
  )) = client.get_profile(authed, "invalid-profile.test")
  let assert Some(wire.Schema) = wire.response_kind(profile_schema_err)
  let assert types.MissingRequiredCondition = profile_missing.condition
  let assert "/did" = wire.value_path(profile_missing.value_path)

  let assert Error(client.WireError(profile_syntax_err)) =
    client.get_profile(authed, "malformed-json.test")
  let assert Some(wire.Syntax) = wire.response_kind(profile_syntax_err)

  let assert Error(client.WireError(profile_empty_err)) =
    client.get_profile(authed, "empty-body.test")
  let assert Some(wire.Syntax) = wire.response_kind(profile_empty_err)

  let assert Error(client.WireError(profile_utf8_err)) =
    client.get_profile(authed, "invalid-utf8.test")
  let assert Some(wire.Utf8) = wire.response_kind(profile_utf8_err)

  let assert Error(client.WireError(profile_html_err)) =
    client.get_profile(authed, "html-ct.test")
  let assert Some(wire.ContentType) = wire.response_kind(profile_html_err)

  let assert Error(client.WireError(profile_latin1_err)) =
    client.get_profile(authed, "charset-latin1.test")
  let assert Some(wire.ContentType) = wire.response_kind(profile_latin1_err)

  let assert Ok(_) = client.get_profile(authed, "charset-utf8.test")

  let assert Error(client.WireError(
    wire.CodecFailure("app.bsky.actor.getProfile", "output", _) as profile_dup_err,
  )) = client.get_profile(authed, "dup-key.test")
  let assert Some(wire.Syntax) = wire.response_kind(profile_dup_err)

  // get_timeline: RI-1..RI-5
  let assert Error(client.WireError(tl_schema_err)) =
    client.get_timeline(authed, None, Some("missing"))
  let assert Some(wire.Schema) = wire.response_kind(tl_schema_err)
  let assert Error(client.WireError(tl_mal_err)) =
    client.get_timeline(authed, None, Some("malformed"))
  let assert Some(wire.Syntax) = wire.response_kind(tl_mal_err)
  let assert Error(client.WireError(tl_empty_err)) =
    client.get_timeline(authed, None, Some("empty"))
  let assert Some(wire.Syntax) = wire.response_kind(tl_empty_err)
  let assert Error(client.WireError(tl_utf8_err)) =
    client.get_timeline(authed, None, Some("utf8"))
  let assert Some(wire.Utf8) = wire.response_kind(tl_utf8_err)
  let assert Error(client.WireError(tl_html_err)) =
    client.get_timeline(authed, None, Some("html"))
  let assert Some(wire.ContentType) = wire.response_kind(tl_html_err)
  let assert Ok(_) = client.get_timeline(authed, None, Some("charset"))
  let assert Error(client.WireError(tl_dup_err)) =
    client.get_timeline(authed, None, Some("dup"))
  let assert Some(wire.Syntax) = wire.response_kind(tl_dup_err)

  // create_post: RI-1..RI-5
  let ts = Some("2026-12-04T00:00:00Z")
  let assert Error(client.WireError(post_schema_err)) =
    client.create_post(authed, "__missing__", ts)
  let assert Some(wire.Schema) = wire.response_kind(post_schema_err)
  let assert Error(client.WireError(post_mal_err)) =
    client.create_post(authed, "__malformed__", ts)
  let assert Some(wire.Syntax) = wire.response_kind(post_mal_err)
  let assert Error(client.WireError(post_empty_err)) =
    client.create_post(authed, "__empty__", ts)
  let assert Some(wire.Syntax) = wire.response_kind(post_empty_err)
  let assert Error(client.WireError(post_utf8_err)) =
    client.create_post(authed, "__utf8__", ts)
  let assert Some(wire.Utf8) = wire.response_kind(post_utf8_err)
  let assert Error(client.WireError(post_html_err)) =
    client.create_post(authed, "__html__", ts)
  let assert Some(wire.ContentType) = wire.response_kind(post_html_err)
  let assert Ok(_) = client.create_post(authed, "__charset__", ts)
  let assert Error(client.WireError(post_dup_err)) =
    client.create_post(authed, "__dup__", ts)
  let assert Some(wire.Syntax) = wire.response_kind(post_dup_err)

  // get_post_thread: RI-1..RI-5
  let assert Error(client.WireError(th_schema_err)) =
    client.get_post_thread(
      authed,
      "at://did:plc:alice/app.bsky.feed.post/missing",
      None,
    )
  let assert Some(wire.Schema) = wire.response_kind(th_schema_err)
  let assert Error(client.WireError(th_mal_err)) =
    client.get_post_thread(
      authed,
      "at://did:plc:alice/app.bsky.feed.post/malformed",
      None,
    )
  let assert Some(wire.Syntax) = wire.response_kind(th_mal_err)
  let assert Error(client.WireError(th_empty_err)) =
    client.get_post_thread(
      authed,
      "at://did:plc:alice/app.bsky.feed.post/empty",
      None,
    )
  let assert Some(wire.Syntax) = wire.response_kind(th_empty_err)
  let assert Error(client.WireError(th_utf8_err)) =
    client.get_post_thread(
      authed,
      "at://did:plc:alice/app.bsky.feed.post/utf8",
      None,
    )
  let assert Some(wire.Utf8) = wire.response_kind(th_utf8_err)
  let assert Error(client.WireError(th_html_err)) =
    client.get_post_thread(
      authed,
      "at://did:plc:alice/app.bsky.feed.post/html",
      None,
    )
  let assert Some(wire.ContentType) = wire.response_kind(th_html_err)
  let assert Ok(_) =
    client.get_post_thread(
      authed,
      "at://did:plc:alice/app.bsky.feed.post/charset",
      None,
    )
  let assert Error(client.WireError(th_dup_err)) =
    client.get_post_thread(
      authed,
      "at://did:plc:alice/app.bsky.feed.post/dup",
      None,
    )
  let assert Some(wire.Syntax) = wire.response_kind(th_dup_err)

  // generic call: RI-1..RI-5
  let call_resolve = fn(handle: String) {
    client.call(
      authed,
      "com.atproto.identity.resolveHandle",
      Some(json.JsonValueObj([#("handle", json.JsonValueStr(handle))])),
      None,
    )
  }
  let assert Error(client.WireError(call_schema_err)) =
    call_resolve("missing.test")
  let assert Some(wire.Schema) = wire.response_kind(call_schema_err)
  let assert Error(client.WireError(call_mal_err)) =
    call_resolve("malformed.test")
  let assert Some(wire.Syntax) = wire.response_kind(call_mal_err)
  let assert Error(client.WireError(call_empty_err)) =
    call_resolve("empty.test")
  let assert Some(wire.Syntax) = wire.response_kind(call_empty_err)
  let assert Error(client.WireError(call_utf8_err)) = call_resolve("utf8.test")
  let assert Some(wire.Utf8) = wire.response_kind(call_utf8_err)
  let assert Error(client.WireError(call_html_err)) = call_resolve("html.test")
  let assert Some(wire.ContentType) = wire.response_kind(call_html_err)
  let assert Ok(Some(_)) = call_resolve("charset.test")
  let assert Error(client.WireError(call_dup_err)) = call_resolve("dup.test")
  let assert Some(wire.Syntax) = wire.response_kind(call_dup_err)

  client.close(authed)
  let observed = peer_stop(peer)
  let assert 36 = list.length(observed)
}

pub fn large_integers_projections_errors_unit_raw_session_and_preferences_test() {
  let #(peer, port) = peer_start(16)
  let endpoint = "http://127.0.0.1:" <> int.to_string(port)
  let assert Ok(base) = client.new(endpoint)
  let authed =
    client.with_bearer(base, "did:plc:alice", "alice.test", "access-tok")

  let assert Ok(large_profile) = client.get_profile(authed, "large-int.test")
  let large_profile_payload =
    lexicon.value_appbskyactordefsprofileviewdetaileddefsprofileviewdetailed(
      lexicon.value_appbskyactorgetprofiledefsmainoutputschema(large_profile),
    )
  let assert types.Present(9_007_199_254_740_993) =
    large_profile_payload.followerscount

  let assert Ok(large_tl) = client.get_timeline(authed, None, Some("large-int"))
  let large_tl_payload =
    lexicon.value_appbskyfeedgettimelinedefsmainoutputschema(large_tl)
  let assert types.Present([feed_item]) = large_tl_payload.feed
  let tl_post =
    lexicon.value_appbskyfeeddefspostviewdefspostview(
      lexicon.value_appbskyfeeddefsfeedviewpostdefsfeedviewpost(feed_item).post
      |> fn(slot) {
        let assert types.Present(v) = slot
        v
      },
    )
  let assert types.Present(9_007_199_254_740_993) = tl_post.likecount

  let assert Ok(large_th) =
    client.get_post_thread(
      authed,
      "at://did:plc:alice/app.bsky.feed.post/largeint",
      None,
    )
  let large_th_payload =
    lexicon.value_appbskyfeedgetpostthreaddefsmainoutputschema(large_th)
  let assert types.Present(lexicon.AppBskyFeedGetPostThreadDefsMainOutputSchemaPropertiesThreadAppBskyFeedDefsThreadViewPost(
    tvp,
  )) = large_th_payload.thread
  let assert types.Present(th_post) = lexicon.preserved_product_value(tvp).post
  let assert types.Present(9_007_199_254_740_993) =
    lexicon.value_appbskyfeeddefspostviewdefspostview(th_post).likecount

  let assert Ok(typed_profile) = client.get_profile(authed, "alice.test")
  let assert Ok(Some(generic_profile)) =
    client.call(
      authed,
      "app.bsky.actor.getProfile",
      Some(json.JsonValueObj([#("actor", json.JsonValueStr("alice.test"))])),
      None,
    )
  let assert Ok(wire_ctx) = wire.initialize()
  let assert Ok(wire_op) = wire.operation(wire_ctx, "app.bsky.actor.getProfile")
  let assert Ok(wire.Json(wire_profile)) =
    wire.decode_output(
      wire_op,
      "application/json",
      bit_array.from_string(
        "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\"}",
      ),
    )
  let assert Ok(typed_as_json) =
    lexicon.to_value_appbskyactorgetprofiledefsmainoutputschema(
      wire.codec_context(wire_ctx),
      typed_profile,
    )
  let assert True = typed_as_json == generic_profile
  let assert True = generic_profile == wire_profile

  let anon = client.without_session(base)
  let assert Error(
    client.XrpcError(
      400,
      wire.DeclaredError(
        "com.atproto.server.createSession",
        "AccountTakedown",
        _,
      ),
    ) as status_err,
  ) = client.login(anon, "alice.test", "bad-password")
  let assert Some(client.KindStatus) = client.session_kind(status_err)
  let assert Error(client.XrpcError(
    404,
    wire.UnknownError(
      "com.atproto.repo.listRecords",
      "NotFound",
      Some("unknown"),
      404,
      _,
      _,
    ),
  )) =
    client.call(
      authed,
      "com.atproto.repo.listRecords",
      Some(
        json.JsonValueObj([
          #("repo", json.JsonValueStr("did:plc:alice")),
          #("collection", json.JsonValueStr("app.bsky.feed.post")),
        ]),
      ),
      None,
    )

  let assert Ok(None) =
    client.call(
      authed,
      "app.bsky.actor.putPreferences",
      None,
      Some(json.JsonValueObj([#("preferences", json.JsonValueArr([]))])),
    )
  let assert Error(client.WireError(unit_nonempty_err)) =
    client.call(
      authed,
      "app.bsky.actor.putPreferences",
      None,
      Some(
        json.JsonValueObj([
          #(
            "preferences",
            json.JsonValueArr([
              json.JsonValueObj([
                #(
                  "$type",
                  json.JsonValueStr("app.bsky.actor.defs#personalDetailsPref"),
                ),
              ]),
            ]),
          ),
        ]),
      ),
    )
  let assert Some(wire.Schema) = wire.response_kind(unit_nonempty_err)

  let assert Error(client.ResponseShape("com.atproto.sync.getRepo", _)) =
    client.call(
      authed,
      "com.atproto.sync.getRepo",
      Some(json.JsonValueObj([#("did", json.JsonValueStr("did:plc:alice"))])),
      None,
    )
  let assert Error(client.WireError(repo_bad_ct_err)) =
    client.call(
      authed,
      "com.atproto.sync.getRepo",
      Some(json.JsonValueObj([#("did", json.JsonValueStr("did:plc:badct"))])),
      None,
    )
  let assert Some(wire.ContentType) = wire.response_kind(repo_bad_ct_err)

  let assert Error(client.WireError(login_ct_err) as login_err) =
    client.login(anon, "alice.test", "bad-ct")
  let assert Some(wire.ContentType) = wire.response_kind(login_ct_err)
  let assert Some(client.KindSchema) = client.session_kind(login_err)
  let assert Ok(None) = client.session(anon)

  let assert Ok(Some(before_authed)) = client.session(authed)
  let assert Error(client.WireError(relogin_ct_err)) =
    client.login(authed, "alice.test", "bad-ct")
  let assert Some(wire.ContentType) = wire.response_kind(relogin_ct_err)
  let assert Ok(Some(after_authed)) = client.session(authed)
  let assert True = before_authed == after_authed

  let c_adult =
    client.with_bearer(
      base,
      "did:plc:alice",
      "alice.test",
      "pref-missing-adult",
    )
  let assert Error(client.WireError(adult_err)) =
    client.call(c_adult, "app.bsky.actor.getPreferences", None, None)
  let assert Some(wire.Schema) = wire.response_kind(adult_err)

  let c_nux =
    client.with_bearer(
      base,
      "did:plc:alice",
      "alice.test",
      "pref-missing-nux-item",
    )
  let assert Error(client.WireError(nux_err)) =
    client.call(c_nux, "app.bsky.actor.getPreferences", None, None)
  let assert Some(wire.Schema) = wire.response_kind(nux_err)

  let c_opt =
    client.with_bearer(
      base,
      "did:plc:alice",
      "alice.test",
      "pref-optional-absent",
    )
  let assert Ok(Some(json.JsonValueObj(pref_root))) =
    client.call(c_opt, "app.bsky.actor.getPreferences", None, None)
  let assert Ok(json.JsonValueArr([
    json.JsonValueObj(feed_pref),
    json.JsonValueObj(muted_pref),
    json.JsonValueObj(ver_pref),
    json.JsonValueObj(live_pref),
  ])) = list.key_find(pref_root, "preferences")
  let assert Error(Nil) = list.key_find(feed_pref, "hideRepliesByUnfollowed")
  let assert Ok(json.JsonValueArr([json.JsonValueObj(muted_word)])) =
    list.key_find(muted_pref, "items")
  let assert Error(Nil) = list.key_find(muted_word, "actorTarget")
  let assert Error(Nil) = list.key_find(ver_pref, "hideBadges")
  let assert Error(Nil) = list.key_find(live_pref, "hideAllFeeds")

  client.close(base)
  client.close(anon)
  client.close(c_adult)
  client.close(c_nux)
  client.close(c_opt)
  let observed = peer_stop(peer)
  let assert 16 = list.length(observed)
}
