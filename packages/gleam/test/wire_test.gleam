import gleam/bit_array
import gleam/list
import gleam/option.{None, Some}
import gleam/uri
import lib
import neco_atproto/adapter
import neco_atproto/lexicon
import neco_atproto/wire.{
  Bytes, CodecFailure, DeclaredError, Empty, InvalidWire, Json, NonJsonFailure,
  SchemaViolation, UnknownError, ValueFailure,
}
import necoherence/exact_json as json
import necoherence/semantic_generation_runtime as runtime
import necoherence/semantic_generation_values as values
import necoherence/semantic_types as types
import necoherence/semantic_validation as validation

pub fn query_defaults_explicit_override_unicode_and_bounds_test() {
  let assert Ok(context) = lib.initialize_context()
  let assert Ok(operation) =
    lib.wire_operation(context, "app.bsky.feed.getTimeline")
  let assert Ok(defaulted) = lib.encode_query(operation, json.JsonValueObj([]))
  let assert True = defaulted == "limit=50"
  let assert Ok(explicit) =
    lib.encode_query(
      operation,
      json.JsonValueObj([
        #("limit", json.JsonValueNum(7)),
        #("cursor", json.JsonValueStr("a +é&")),
      ]),
    )
  let assert Ok(pairs) = uri.parse_query(explicit)
  let assert Ok("7") = list.key_find(pairs, "limit")
  let assert Ok("a +é&") = list.key_find(pairs, "cursor")
  let assert Error(ValueFailure("app.bsky.feed.getTimeline", "parameters", _)) =
    lib.encode_query(
      operation,
      json.JsonValueObj([#("limit", json.JsonValueNum(101))]),
    )
  list.each(
    [
      json.JsonValueBool(True),
      json.JsonValueNull,
      json.JsonValueObj([#("nested", json.JsonValueArr([]))]),
      json.JsonValueArr([json.JsonValueNull]),
    ],
    fn(unknown) {
      let assert Ok(query) =
        lib.encode_query(
          operation,
          json.JsonValueObj([
            #("future", unknown),
            #("cursor", json.JsonValueStr("next")),
          ]),
        )
      let assert Ok(pairs) = uri.parse_query(query)
      let assert True = list.length(pairs) == 2
      let assert Ok("50") = list.key_find(pairs, "limit")
      let assert Ok("next") = list.key_find(pairs, "cursor")
    },
  )
  let assert Ok(request) =
    lib.encode_request(operation, json.JsonValueObj([]), Empty, None)
  let assert True =
    request.method == "GET"
    && request.path == "/xrpc/app.bsky.feed.getTimeline"
    && request.body == <<>>
}

pub fn repeated_query_values_keep_per_name_order_and_subscription_uses_get_test() {
  let assert Ok(context) = lib.initialize_context()
  let assert Ok(posts) =
    lib.wire_operation(context, "app.bsky.graph.getStarterPacks")
  let first = "at://did:plc:abc/app.bsky.feed.post/one"
  let second = "at://did:plc:abc/app.bsky.feed.post/two"
  let assert Ok(query) =
    lib.encode_query(
      posts,
      json.JsonValueObj([
        #(
          "uris",
          json.JsonValueArr([
            json.JsonValueStr(first),
            json.JsonValueStr(second),
            json.JsonValueStr(first),
          ]),
        ),
      ]),
    )
  let assert Ok(pairs) = uri.parse_query(query)
  let assert True =
    pairs == [#("uris", first), #("uris", second), #("uris", first)]
  let assert Ok(subscription) =
    lib.wire_operation(context, "com.atproto.sync.subscribeRepos")
  let assert Ok(request) =
    lib.encode_request(
      subscription,
      json.JsonValueObj([#("cursor", json.JsonValueNum(42))]),
      Empty,
      None,
    )
  let assert True =
    request.method == "GET"
    && request.path == "/xrpc/com.atproto.sync.subscribeRepos"
    && request.query == "cursor=42"
}

pub fn json_procedure_and_binary_body_preserve_values_test() {
  let assert Ok(context) = lib.initialize_context()
  let assert Ok(session) =
    lib.wire_operation(context, "com.atproto.server.createSession")
  let body =
    json.JsonValueObj([
      #("identifier", json.JsonValueStr("a@example.test")),
      #("password", json.JsonValueStr("value")),
      #("allowTakendown", json.JsonValueBool(False)),
    ])
  let assert Ok(request) =
    lib.encode_request(session, json.JsonValueObj([]), Json(body), None)
  let assert True =
    request.method == "POST"
    && request.path == "/xrpc/com.atproto.server.createSession"
    && request.content_type == Some("application/json")
  let assert Ok(text) = bit_array.to_string(request.body)
  let assert Ok(json.JsonValueObj(fields)) = values.parse_wire(text)
  let assert Ok(json.JsonValueBool(False)) =
    list.key_find(fields, "allowTakendown")
  let assert Ok(json.JsonValueStr("value")) = list.key_find(fields, "password")
  let assert Error(ValueFailure(_, "input", _)) =
    lib.encode_request(
      session,
      json.JsonValueObj([]),
      Json(json.JsonValueObj([#("identifier", json.JsonValueStr("value"))])),
      None,
    )
  let assert Error(wire.InvalidWire(_, "input", "content-type-mismatch")) =
    lib.encode_request(
      session,
      json.JsonValueObj([]),
      Json(body),
      Some("text/plain"),
    )
  let assert Ok(chosen) =
    lib.encode_request(
      session,
      json.JsonValueObj([]),
      Json(body),
      Some("Application/JSON; charset=utf-8"),
    )
  let assert True =
    chosen.content_type == Some("Application/JSON; charset=utf-8")
  let assert Ok(upload) =
    lib.wire_operation(context, "com.atproto.repo.uploadBlob")
  let bytes = <<255, 0, 128, 1>>
  let assert Ok(binary) =
    lib.encode_request(
      upload,
      json.JsonValueObj([]),
      Bytes(bytes),
      Some("application/octet-stream"),
    )
  let assert True =
    binary.body == bytes
    && binary.body_encoding == Some("*/*")
    && binary.content_type == Some("application/octet-stream")
  let assert Error(wire.InvalidWire(_, "input", "content-type-required")) =
    lib.encode_request(upload, json.JsonValueObj([]), Bytes(bytes), None)
  let assert Error(wire.InvalidWire(_, "input", "content-type-required")) =
    lib.encode_request(upload, json.JsonValueObj([]), Bytes(bytes), Some("*/*"))
}

pub fn output_decoder_checks_json_schema_and_keeps_raw_bytes_test() {
  let assert Ok(context) = lib.initialize_context()
  let assert Ok(timeline) =
    lib.wire_operation(context, "app.bsky.feed.getTimeline")
  let assert Ok(Json(json.JsonValueObj([#("feed", json.JsonValueArr([]))]))) =
    lib.decode_output(
      timeline,
      "Application/Json; charset=utf-8",
      bit_array.from_string("{\"feed\":[]}"),
    )
  let assert Error(ValueFailure(_, "output", _)) =
    lib.decode_output(timeline, "application/json", bit_array.from_string("{}"))
  let assert Ok(repo) = lib.wire_operation(context, "com.atproto.sync.getRepo")
  let assert Ok(Bytes(<<255, 0, 128>>)) =
    lib.decode_output(repo, "application/vnd.ipld.car", <<255, 0, 128>>)
  let assert Ok(preferences) =
    lib.wire_operation(context, "app.bsky.actor.getPreferences")
  let raw = bit_array.from_string("{\"preferences\":[]}")
  let assert Ok(Json(json.JsonValueObj([#("preferences", json.JsonValueArr([]))]))) =
    lib.decode_output(preferences, "application/json", raw)
  let assert Ok(session) =
    lib.wire_operation(context, "com.atproto.server.getSession")
  let assert Error(ValueFailure(_, "output", _)) =
    lib.decode_output(session, "application/json", raw)
}

pub fn error_variants_keep_status_raw_bytes_and_generated_schema_cause_test() {
  let assert Ok(context) = lib.initialize_context()
  let assert Ok(operation) =
    lib.wire_operation(context, "com.atproto.server.createSession")
  let assert Ok(DeclaredError(
    "com.atproto.server.createSession",
    "AccountTakedown",
    Some("é"),
  )) =
    lib.decode_xrpc_error(
      operation,
      400,
      "application/json",
      bit_array.from_string("{\"error\":\"AccountTakedown\",\"message\":\"é\"}"),
    )
  let assert Ok(DeclaredError(
    "com.atproto.server.createSession",
    "AccountTakedown",
    None,
  )) =
    lib.decode_xrpc_error(
      operation,
      400,
      "text/plain",
      bit_array.from_string("{\"error\":\"AccountTakedown\"}"),
    )
  list.each(["text/plain", ""], fn(content_type) {
    let assert Ok(DeclaredError(_, "AccountTakedown", None)) =
      lib.decode_xrpc_error(
        operation,
        400,
        content_type,
        bit_array.from_string("{\"error\":\"AccountTakedown\"}"),
      )
    let assert Ok(UnknownError(_, "NewError", None, 503, _, _)) =
      lib.decode_xrpc_error(
        operation,
        503,
        content_type,
        bit_array.from_string("{\"error\":\"NewError\"}"),
      )
    let assert Ok(SchemaViolation(_, "/error", "type", 400, _, _, Some(_))) =
      lib.decode_xrpc_error(
        operation,
        400,
        content_type,
        bit_array.from_string("{\"error\":17}"),
      )
  })
  let raw = bit_array.from_string("{\"error\":\"NewError\"}")
  let assert Ok(UnknownError(
    "com.atproto.server.createSession",
    "NewError",
    None,
    503,
    found,
    "application/json",
  )) = lib.decode_xrpc_error(operation, 503, "application/json", raw)
  let assert True = found == raw
  let invalid = [
    #("{}", "/error", "required", True),
    #("{\"error\":1}", "/error", "type", True),
    #("{\"error\":null}", "/error", "type", True),
    #("{\"error\":\"Name\",\"message\":1}", "/message", "type", True),
    #("{\"error\":\"Name\",\"message\":null}", "/message", "type", True),
    #("{\"error\":\"Bad Name\"}", "/error", "no_whitespace", False),
    #("{\"error\":\"Bad\\tName\"}", "/error", "no_whitespace", False),
    #("{\"error\":\"Érror\"}", "/error", "ascii", False),
  ]
  list.each(invalid, fn(input) {
    let raw = bit_array.from_string(input.0)
    let assert Ok(failure) =
      lib.decode_xrpc_error(operation, 409, "application/json", raw)
    let assert SchemaViolation(
      _,
      field,
      condition,
      409,
      found,
      "application/json",
      cause,
    ) = failure
    let assert True =
      field == input.1
      && condition == input.2
      && found == raw
      && { cause != None } == input.3
    let assert json.JsonValueObj(fields) = lib.normalize_xrpc_error(failure)
    let assert Ok(json.JsonValueNum(409)) = list.key_find(fields, "status")
  })
  list.each(
    [
      <<255>>,
      <<>>,
      bit_array.from_string("[]"),
      bit_array.from_string("{\"error\":"),
    ],
    fn(raw) {
      let assert Ok(NonJsonFailure(_, 502, found, "application/json")) =
        lib.decode_xrpc_error(operation, 502, "application/json", raw)
      let assert True = found == raw
    },
  )
}

pub fn operation_descriptors_keep_type_ids_source_and_declared_auth_test() {
  let assert Ok(context) = lib.initialize_context()
  let library = lib.adapter_library(context)
  let assert Ok(operations) = lib.operation_descriptors(library)
  let assert Ok(subscriptions) = lib.subscription_descriptors(library)
  let all = list.append(operations, subscriptions)
  let assert True = list.length(all) == 64
  list.each(all, fn(declared) {
    let assert Ok(identity) = adapter.text(declared, "identity")
    let assert Ok(operation) = lib.wire_operation(context, identity)
    let assert Ok(normalized) = lib.wire_operation_value(operation)
    let assert Ok(found_identity) =
      adapter.text(normalized, "operation_identity")
    let assert True = found_identity == identity
    let assert Ok(auth) = adapter.field(declared, "auth_basis")
    let assert Ok(status) = adapter.text(auth, "status")
    let assert Ok(normalized_status) = adapter.text(normalized, "auth")
    let assert True = normalized_status == status
    let assert Ok("SDK route policy") = adapter.text(auth, "owner")
    let assert Ok(source) = adapter.field(declared, "source")
    let assert Ok(original) = adapter.field(source, "source")
    let assert Ok("bluesky-social/atproto") =
      adapter.text(original, "repository")
    let assert Ok(revision) = adapter.text(original, "revision")
    let assert True = revision != ""
  })
  list.each(
    [
      #("app.bsky.feed.getTimeline", "required"),
      #("app.bsky.actor.getProfile", "optional"),
      #("com.atproto.identity.resolveHandle", "none"),
      #("com.atproto.sync.subscribeRepos", "none"),
    ],
    fn(row) {
      let #(identity, status) = row
      let assert Ok(operation) = lib.wire_operation(context, identity)
      let assert Ok(normalized) = lib.wire_operation_value(operation)
      let assert Ok(found) = adapter.text(normalized, "auth")
      let assert True = found == status
    },
  )
  let assert Ok(session) =
    lib.wire_operation(context, "com.atproto.server.createSession")
  let assert wire.Operation(declared) = lib.wire_declaration(session)
  let assert True =
    declared.input.type_id
    == "com.atproto.server.createSession@/defs/main/input/schema"
  let assert True =
    declared.output.type_id
    == "com.atproto.server.createSession@/defs/main/output/schema"
  let assert Ok(origins) = lib.source_evidence(declared.input.type_id)
  let assert [origin, ..] = origins
  let assert True = origin.source.repository == "bluesky-social/atproto"
  let assert True =
    origin.source.path == "lexicons/com/atproto/server/createSession.json"
  let assert True = origin.locator == ["/defs/main/input/schema"]
  let assert Ok(normalized) = lib.wire_operation_value(session)
  let assert Ok(json.JsonValueArr([
    json.JsonValueStr("com.atproto.server.createSession#main/input/schema"),
  ])) = adapter.field(normalized, "input_schema_identity")
  let assert Ok(json.JsonValueStr(
    "com.atproto.server.createSession#main/output/schema",
  )) = adapter.field(normalized, "output_schema_identity")
  let assert Ok(json.JsonValueArr([
    json.JsonValueStr("input"),
    json.JsonValueStr("output"),
    json.JsonValueStr("errors"),
  ])) = adapter.field(normalized, "failure_phases")
  let assert Ok(json.JsonValueArr([json.JsonValueObj(provenance)])) =
    adapter.field(normalized, "input_provenance")
  let assert Ok(json.JsonValueStr("/defs/main/input/schema")) =
    list.key_find(provenance, "schema_pointer")
  let classes = [
    #("app.bsky.feed.getTimeline", "Q-JSON"),
    #("com.atproto.server.createSession", "P-JSON"),
    #("com.atproto.repo.uploadBlob", "P-BINARY"),
    #("com.atproto.sync.getRepo", "Q-BINARY"),
    #("com.atproto.sync.subscribeRepos", "S-FRAME"),
  ]
  list.each(classes, fn(example) {
    let assert Ok(operation) = lib.wire_operation(context, example.0)
    let assert Ok(normalized) = lib.wire_operation_value(operation)
    let assert Ok(effect) = adapter.text(normalized, "effect_class")
    let assert True = effect == example.1
  })
  let assert Ok(external) = lib.external_catalog(library)
  let assert Ok(conditions) = adapter.items(external, "conditions")
  let assert Ok([]) = adapter.items(external, "bindings")
  let assert True = list.length(conditions) == 12
}

pub fn type_id_dispatch_and_source_evidence_cover_public_catalog_test() {
  let assert Ok(context) = lib.initialize_context()
  let assert Error(wire.UnknownType("unknown")) =
    lib.decode_value(context, "unknown", "{}")
  let assert Error(wire.UnknownType("unknown")) = lib.source_evidence("unknown")
  let assert Error(wire.UnknownOperation("unknown")) =
    lib.wire_operation(context, "unknown")
  list.each(adapter.type_ids, fn(type_id) {
    let assert Some(descriptor) = adapter.type_descriptor(type_id)
    let assert True = descriptor.type_id == type_id
    let assert Ok([origin, ..]) = lib.source_evidence(type_id)
    let assert True =
      origin.source.repository != ""
      && origin.source.revision != ""
      && origin.source.path != ""
      && origin.locator != []
  })
  let assert Ok(value) =
    lib.decode_value(
      context,
      "neco.atproto.xrpc#errorBody@/defs/errorBody",
      "{\"error\":\"UnknownFutureError\",\"future\":7}",
    )
  let assert Ok(json.JsonValueNum(7)) = adapter.field(value, "future")
}

pub fn decode_output_invariants_and_typed_projection_test() {
  let assert Ok(context) = lib.initialize_context()
  let assert Ok(profile) =
    lib.wire_operation(context, "app.bsky.actor.getProfile")
  let valid_profile =
    bit_array.from_string(
      "{\"did\":\"did:plc:alice\",\"handle\":\"alice.test\",\"displayName\":\"Alice\"}",
    )

  // Content-type rules: case-insensitive media type and charset=utf-8 accepted; other charset or media type rejected
  list.each(
    [
      "application/json",
      "Application/JSON; Charset=UTF-8",
      "application/json; charset=\"utf-8\"; foo=bar",
    ],
    fn(ct) {
      let assert Ok(Json(_)) = lib.decode_output(profile, ct, valid_profile)
      let assert Ok(typed) =
        lib.decode_output_typed(
          profile,
          ct,
          valid_profile,
          lexicon.from_value_appbskyactorgetprofiledefsmainoutputschema,
        )
      let assert Ok(json_from_typed) =
        lexicon.to_value_appbskyactorgetprofiledefsmainoutputschema(
          wire.codec_context(context),
          typed,
        )
      let assert Ok(Json(json_from_generic)) =
        lib.decode_output(profile, ct, valid_profile)
      let assert True = json_from_typed == json_from_generic
    },
  )

  list.each(
    [
      "",
      "text/html",
      "application/json; charset=latin1",
      "application/json; charset",
    ],
    fn(bad_ct) {
      let assert Error(err) = lib.decode_output(profile, bad_ct, valid_profile)
      let assert Some(wire.ContentType) = lib.wire_response_kind(err)
      let assert Error(typed_err) =
        lib.decode_output_typed(
          profile,
          bad_ct,
          valid_profile,
          lexicon.from_value_appbskyactorgetprofiledefsmainoutputschema,
        )
      let assert Some(wire.ContentType) = lib.wire_response_kind(typed_err)
    },
  )

  // Invalid UTF-8
  let assert Error(utf8_err) =
    lib.decode_output(profile, "application/json", <<255, 254, 0>>)
  let assert Some(wire.Utf8) = lib.wire_response_kind(utf8_err)

  // Malformed JSON, empty body, and duplicate keys map to Syntax
  list.each(
    [
      <<>>,
      bit_array.from_string("{\"did\":"),
      bit_array.from_string(
        "{\"did\":\"did:plc:a\",\"did\":\"did:plc:b\",\"handle\":\"alice.test\"}",
      ),
    ],
    fn(bad_json) {
      let assert Error(
        CodecFailure("app.bsky.actor.getProfile", "output", _) as err,
      ) = lib.decode_output(profile, "application/json", bad_json)
      let assert Some(wire.Syntax) = lib.wire_response_kind(err)
    },
  )

  // Schema failure retains MissingRequired path
  let assert Error(
    ValueFailure(
      "app.bsky.actor.getProfile",
      "output",
      runtime.Constraint(validation.Rejected(cause)),
    ) as schema_err,
  ) =
    lib.decode_output(
      profile,
      "application/json",
      bit_array.from_string("{\"handle\":\"alice.test\"}"),
    )
  let assert Some(wire.Schema) = lib.wire_response_kind(schema_err)
  let assert types.MissingRequiredCondition = cause.condition
  let assert "/did" = wire.value_path(cause.value_path)

  // Unit non-empty body fails with Schema
  let assert Ok(delete_session) =
    lib.wire_operation(context, "com.atproto.server.deleteSession")
  let assert Ok(Empty) =
    lib.decode_output(delete_session, "application/json", <<>>)
  let assert Error(
    InvalidWire("com.atproto.server.deleteSession", "output", _) as unit_err,
  ) =
    lib.decode_output(
      delete_session,
      "application/json",
      bit_array.from_string("{}"),
    )
  let assert Some(wire.Schema) = lib.wire_response_kind(unit_err)

  // RawBody checks content-type and preserves bytes
  let assert Ok(get_repo) =
    lib.wire_operation(context, "com.atproto.sync.getRepo")
  let assert Ok(Bytes(<<1, 2, 3>>)) =
    lib.decode_output(get_repo, "Application/Vnd.Ipld.Car", <<1, 2, 3>>)
  let assert Error(repo_err) =
    lib.decode_output(get_repo, "application/json", <<1, 2, 3>>)
  let assert Some(wire.ContentType) = lib.wire_response_kind(repo_err)

  // getPreferences output defaults are not materialized
  let assert Ok(preferences) =
    lib.wire_operation(context, "app.bsky.actor.getPreferences")
  let assert Error(pref_adult_err) =
    lib.decode_output(
      preferences,
      "application/json",
      bit_array.from_string(
        "{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#adultContentPref\"}]}",
      ),
    )
  let assert Some(wire.Schema) = lib.wire_response_kind(pref_adult_err)
  let assert Error(pref_nux_err) =
    lib.decode_output(
      preferences,
      "application/json",
      bit_array.from_string(
        "{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#bskyAppStatePref\",\"nuxs\":[{\"id\":\"n1\"}]}]}",
      ),
    )
  let assert Some(wire.Schema) = lib.wire_response_kind(pref_nux_err)
  let assert Ok(Json(json.JsonValueObj(pref_root))) =
    lib.decode_output(
      preferences,
      "application/json",
      bit_array.from_string(
        "{\"preferences\":[{\"$type\":\"app.bsky.actor.defs#feedViewPref\",\"feed\":\"home\"},{\"$type\":\"app.bsky.actor.defs#verificationPrefs\"},{\"$type\":\"app.bsky.actor.defs#liveEventPreferences\"}]}",
      ),
    )
  let assert Ok(json.JsonValueArr([
    json.JsonValueObj(feed_pref),
    json.JsonValueObj(ver_pref),
    json.JsonValueObj(live_pref),
  ])) = list.key_find(pref_root, "preferences")
  let assert Error(Nil) = list.key_find(feed_pref, "hideRepliesByUnfollowed")
  let assert Error(Nil) = list.key_find(ver_pref, "hideBadges")
  let assert Error(Nil) = list.key_find(live_pref, "hideAllFeeds")
}
